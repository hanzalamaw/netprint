"""Live capture engine: sniff an adapter with Scapy and update per-device features per packet.

Runs inside the server process. Needs Npcap + Administrator on Windows.
Special interface name "__demo__" replays the bundled sample captures (no admin needed).
"""
from __future__ import annotations

import copy
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime

from scapy.all import AsyncSniffer, PcapReader, PcapWriter, conf

from . import config as C
from .extract import Collector

DEMO = "__demo__"


def _wireshark_dir_candidates():
    pf = [os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]
    dirs = [os.path.join(d, "Wireshark") for d in pf]
    # Wireshark can be installed to a custom drive/folder. Read its registered install
    # location instead of assuming the default C:\Program Files path.
    if sys.platform.startswith("win"):
        try:
            import winreg
            uninstall_keys = (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Wireshark",
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Wireshark",
            )
            app_paths = (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Wireshark.exe",
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\Wireshark.exe",
            )
            for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                for key_path in uninstall_keys:
                    try:
                        with winreg.OpenKey(hive, key_path) as key:
                            location, _ = winreg.QueryValueEx(key, "InstallLocation")
                            if location:
                                dirs.append(location.strip().strip('"'))
                    except OSError:
                        pass
                for key_path in app_paths:
                    try:
                        with winreg.OpenKey(hive, key_path) as key:
                            exe_path, _ = winreg.QueryValueEx(key, None)
                            if exe_path:
                                dirs.append(os.path.dirname(exe_path.strip().strip('"')))
                    except OSError:
                        pass
        except (ImportError, OSError):
            pass
    dirs.extend(["/usr/bin", "/Applications/Wireshark.app/Contents/MacOS"])
    # Preserve order while avoiding duplicate paths.
    return list(dict.fromkeys(d for d in dirs if d))


def find_tool(name):
    """Locate dumpcap / Wireshark executables (registry, install dir, PATH, or WIRESHARK_DIR)."""
    exe = name + (".exe" if sys.platform.startswith("win") else "")
    dirs = ([os.environ["WIRESHARK_DIR"]] if os.environ.get("WIRESHARK_DIR") else []) + _wireshark_dir_candidates()
    for d in dirs:
        f = os.path.join(d, exe)
        if os.path.isfile(f):
            return f
    return shutil.which(name)


def list_wireshark_interfaces():
    """Adapters as seen by Wireshark's own capture engine (dumpcap -D)."""
    dc = find_tool("dumpcap")
    if not dc:
        return []
    try:
        txt = subprocess.run([dc, "-D"], capture_output=True, text=True, timeout=10).stdout
    except Exception:                                                    # noqa: BLE001
        return []
    hot = {getattr(i, "name", "") for i in conf.ifaces.values() if (getattr(i, "ip", "") or "") == "192.168.137.1"}
    out = []
    for line in txt.splitlines():
        m = re.match(r"^(\d+)\.\s+(\S+)(?:\s+\((.*)\))?", line.strip())
        if m:
            idx, dev, friendly = m.group(1), m.group(2), m.group(3) or m.group(2)
            out.append({"name": idx, "description": friendly, "ip": "", "recommended": friendly in hot})
    out.sort(key=lambda x: (not x["recommended"], int(x["name"])))
    return out


def list_interfaces():
    out = []
    try:
        for i in conf.ifaces.values():
            ip = getattr(i, "ip", "") or ""
            out.append({"name": getattr(i, "name", str(i)), "description": getattr(i, "description", "") or "",
                        "ip": ip, "recommended": ip == "192.168.137.1"})
    except Exception:                                                     # noqa: BLE001
        # Keep the synthetic replay available even when Npcap is not installed.
        out = []
    out.sort(key=lambda x: (not x["recommended"], x["name"].lower()))
    out.append({"name": DEMO, "description": "Demo replay (fake sample traffic, no admin needed)", "ip": "", "recommended": False})
    return out


class LiveEngine:
    def __init__(self):
        self.lock = threading.RLock()
        self.sn, self.thread, self.stop_flag = None, None, threading.Event()
        self._reset()

    def _reset(self):
        self.col, self.running, self.iface, self.error, self.backend = None, False, "", "", "direct"
        self.proc = None
        self.started, self.total, self.pcap_path, self.writer = 0.0, 0, "", None
        self.events, self.seen = deque(maxlen=80), {}
        self.rate = deque(maxlen=8)

    # ---------------------------------------------------------------- control
    def start(self, iface: str, save: bool = True, backend: str = "direct"):
        self.stop()
        with self.lock:
            self._reset()
            self.iface, self.started, self.backend = iface, time.time(), backend
            self.col = Collector("live", 0, t0=self.started)
            self.stop_flag.clear()
            if save and iface != DEMO:
                C.CAPTURES_DIR.mkdir(exist_ok=True)
                self.pcap_path = str(C.CAPTURES_DIR / f"live_{datetime.now():%Y%m%d_%H%M%S}.pcap")
                self.writer = PcapWriter(self.pcap_path, append=False, sync=False, linktype=1)
            self.running = True
        if iface == DEMO:
            self.thread = threading.Thread(target=self._demo, daemon=True)
            self.thread.start()
            return
        if backend == "wireshark":
            return self._start_dumpcap(iface)
        try:
            self.sn = AsyncSniffer(iface=iface, prn=self._on, store=False)
            self.sn.start()
            time.sleep(1.0)
            err = getattr(self.sn, "exception", None)
            if err or not getattr(self.sn, "running", True):
                raise RuntimeError(str(err) or "sniffer stopped immediately")
        except Exception as e:                                           # noqa: BLE001
            self.error = (f"Could not capture on '{iface}': {e}. Run the terminal as Administrator "
                          "and make sure Npcap is installed.")
            self.stop(keep_error=True)

    def _start_dumpcap(self, iface):
        """Use Wireshark's own capture engine (dumpcap) and stream its pcap output into the collector."""
        dc = find_tool("dumpcap")
        if not dc:
            self.error = ("Wireshark's dumpcap was not found. Install Wireshark, or set the environment variable "
                          "WIRESHARK_DIR to its folder (e.g. C:\\Program Files\\Wireshark).")
            self.running = False
            return
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            self.proc = subprocess.Popen([dc, "-i", iface, "-P", "-w", "-", "-q"],
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, creationflags=flags)
        except Exception as e:                                           # noqa: BLE001
            self.error, self.running = f"Could not start dumpcap: {e}", False
            return
        self.thread = threading.Thread(target=self._read_proc, args=(self.proc,), daemon=True)
        self.thread.start()
        time.sleep(1.2)
        if self.proc.poll() is not None:
            err = (self.proc.stderr.read() or b"").decode("utf-8", "ignore").strip()[:300]
            self.error = f"dumpcap stopped: {err or 'unknown error'}. Check the adapter and Npcap/admin rights."
            self.stop(keep_error=True)

    def _read_proc(self, proc):
        try:
            for pkt in PcapReader(proc.stdout):
                if self.stop_flag.is_set():
                    break
                self._on(pkt)
        except Exception:                                                # noqa: BLE001
            pass

    def stop(self, keep_error=False):
        self.stop_flag.set()
        proc, self.proc = getattr(self, "proc", None), None
        if proc is not None:
            try:
                proc.terminate()
            except Exception:                                            # noqa: BLE001
                pass
        sn, self.sn = self.sn, None
        if sn is not None:
            try:
                sn.stop()
            except Exception:                                            # noqa: BLE001
                pass
        with self.lock:
            self.running = False
            if self.writer:
                try:
                    self.writer.close()
                except Exception:                                        # noqa: BLE001
                    pass
                self.writer = None
            if not keep_error:
                self.error = self.error

    def clear(self):
        was = self.iface
        self.stop()
        with self.lock:
            self._reset()
            self.iface = was

    # ---------------------------------------------------------------- packets
    def _on(self, pkt):
        with self.lock:
            if not self.running:
                return
            self.total += 1
            self.col.feed(pkt)
            if self.writer:
                self.writer.write(pkt)

    def _demo(self):
        files = [C.SAMPLE_DIR / "captures" / "session1.pcap", C.SAMPLE_DIR / "new_device_session.pcap"]
        for k, f in enumerate(files):
            if not f.exists():
                continue
            last = None
            with PcapReader(str(f)) as rd:
                for pkt in rd:
                    if self.stop_flag.is_set():
                        return
                    t = float(pkt.time)
                    if last is not None:
                        time.sleep(min(max(t - last, 0) / 4, 0.25))
                    last = t
                    pkt.time = time.time()
                    self._on(pkt)
            time.sleep(4)
        with self.lock:
            self.running = False

    # ---------------------------------------------------------------- state
    def records(self):
        with self.lock:
            if self.writer:
                try:
                    self.writer.flush()
                except Exception:                                        # noqa: BLE001
                    pass
            return copy.deepcopy(self.col.records()) if self.col else []

    def meta(self):
        now = time.time()
        with self.lock:
            self.rate.append((now, self.total))
            (t0, n0) = self.rate[0]
            pps = round((self.total - n0) / (now - t0), 1) if now - t0 > 0.3 else 0
            return {"running": self.running, "iface": self.iface, "backend": self.backend, "error": self.error, "pps": pps,
                    "total": self.total, "elapsed": round(now - self.started) if self.started else 0,
                    "pcap": self.pcap_path.split("\\")[-1].split("/")[-1] if self.pcap_path else ""}

    def track(self, devices, baseline_size):
        """Record join / identification events; add timing fields to each device dict."""
        t = time.time() - self.started
        for d in devices:
            if d["category"] == C.INFRA:
                continue
            s = self.seen.get(d["mac"])
            if s is None:
                s = self.seen[d["mac"]] = {"first": t, "ident": None}
                tail = " ⚠ NOT in your baseline" if baseline_size and not d["known"] else ""
                self.events.appendleft({"t": round(t), "type": "join", "text": f"{d['name']} joined{tail}"})
            if s["ident"] is None and d["category"] in C.CATEGORIES:
                s["ident"] = t
                self.events.appendleft({"t": round(t), "type": "ident",
                                       "text": f"Identified {d['name']} as {d['category']} ({round(d['confidence'] * 100)}%) after {round(t - s['first'])}s"})
            d["first_seen_s"] = round(s["first"], 1)
            d["identified_s"] = round(s["ident"] - s["first"], 1) if s["ident"] is not None else None


engine = LiveEngine()
