"""Packets -> per-device feature records (Scapy).

Every Ethernet source MAC becomes a "device". For each device we collect only
OBSERVABLE METADATA (DHCP options, TTL, DNS names, mDNS/SSDP, TLS SNI, ports).
We never read encrypted payloads.
"""
from __future__ import annotations

import ipaddress
import re
import statistics
from pathlib import Path

from scapy.all import ARP, Ether, IP, IPv6, PcapReader, TCP, UDP
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS
from scapy.packet import NoPayload

from .oui import is_random, lookup_vendor

COUNT_FIELDS = ["n_pkts", "bytes", "arp_pkts", "dns_pkts", "dot_pkts", "mdns_pkts",
                "ssdp_pkts", "dhcp_pkts", "quic_pkts", "tls_pkts", "http_pkts",
                "cleartext_other_pkts", "other_pkts"]
LIST_FIELDS = ["ips", "mdns_adv", "mdns_q", "ssdp", "http_ua", "cleartext_protocols",
               "dhcp_msgtypes", "ext_ips"]
DICT_FIELDS = ["dns_counts", "sni_counts", "http_host_counts"]
CLEARTEXT_PORTS = {21: "ftp", 23: "telnet", 25: "smtp", 110: "pop3", 143: "imap"}
HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"OPTIONS ")


# ---------------------------------------------------------------- helpers
def _new(mac, session, widx, t0):
    r = {"mac": mac, "session": session, "window": widx, "capture_start": t0,
         "first_ts": None, "last_ts": None, "ttl_samples": [], "dhcp_opt55": [],
         "dhcp_hostname": "", "dhcp_vendor_class": "", "is_dhcp_server": False, "act": {}}
    for f in COUNT_FIELDS:
        r[f] = 0
    for f in LIST_FIELDS:
        r[f] = []
    for f in DICT_FIELDS:
        r[f] = {}
    return r


def _add(lst, val, cap=60):
    if val and val not in lst and len(lst) < cap:
        lst.append(val)


def _bump(d, key, n=1):
    d[key] = d.get(key, 0) + n


def _txt(v):
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="ignore").strip("\x00 ")
    return str(v).strip()


def _dns_of(pkt):
    if DNS in pkt:
        return pkt[DNS]
    try:
        return DNS(bytes(pkt[UDP].payload))
    except Exception:
        return None


def _iter_rr(x):
    """Scapy versions differ: DNS sections may be a list or a packet chain."""
    if x is None:
        return
    if isinstance(x, (list, tuple)):
        yield from x
        return
    cur = x
    while cur is not None and not isinstance(cur, NoPayload):
        yield cur
        cur = cur.payload


def _name(v):
    return _txt(v).rstrip(".").lower()


def parse_sni(payload: bytes):
    """Extract the Server Name Indication from a TLS ClientHello (or None)."""
    try:
        if len(payload) < 45 or payload[0] != 0x16 or payload[5] != 0x01:
            return None
        pos = 9 + 2 + 32                                   # hs header, version, random
        pos += 1 + payload[pos]                            # session id
        pos += 2 + int.from_bytes(payload[pos:pos + 2], "big")   # cipher suites
        pos += 1 + payload[pos]                            # compression
        total = int.from_bytes(payload[pos:pos + 2], "big")
        pos += 2
        end = min(len(payload), pos + total)
        while pos + 4 <= end:
            etype = int.from_bytes(payload[pos:pos + 2], "big")
            elen = int.from_bytes(payload[pos + 2:pos + 4], "big")
            pos += 4
            if etype == 0:                                  # server_name
                nlen = int.from_bytes(payload[pos + 3:pos + 5], "big")
                return payload[pos + 5:pos + 5 + nlen].decode("ascii", "ignore").lower() or None
            pos += elen
    except Exception:
        return None
    return None


def _ssdp_info(payload: bytes):
    out = []
    for line in payload.decode("latin-1", errors="ignore").split("\r\n"):
        k, _, v = line.partition(":")
        if k.strip().upper() in ("SERVER", "USER-AGENT", "ST", "NT"):
            out.append(f"{k.strip().upper()}: {v.strip()}"[:160])
    return out


def _http_info(payload: bytes):
    host = ua = None
    for line in payload.decode("latin-1", errors="ignore").split("\r\n")[1:]:
        low = line.lower()
        if low.startswith("host:"):
            host = line[5:].strip().lower()
        elif low.startswith("user-agent:"):
            ua = line[11:].strip()[:120]
    return host, ua


def finalize(r):
    s = r["ttl_samples"]
    if s:
        med = statistics.median(s)
        r["ttl_median"] = med
        r["ttl_init"] = next((c for c in (32, 64, 128, 255) if med <= c), 255)
    else:
        r["ttl_median"], r["ttl_init"] = None, None
    r["vendor"] = lookup_vendor(r["mac"]) or ""
    r["randomized_mac"] = is_random(r["mac"])
    if r["first_ts"] is not None and r["capture_start"] is not None:
        r["first_seen_offset"] = round(r["first_ts"] - r["capture_start"], 3)
    else:
        r["first_seen_offset"] = None
    return r


# ---------------------------------------------------------------- main API
class Collector:
    """Incremental packet -> per-device record builder (used for files AND live capture)."""

    def __init__(self, session="live", window: float = 0, t0=None):
        self.session, self.window, self.t0 = session, window, t0
        self.devices = {}

    def records(self):
        return [finalize(r) for r in self.devices.values()]

    def feed(self, pkt):
        if Ether not in pkt:
            return
        ts = float(pkt.time)
        if self.t0 is None:
            self.t0 = ts
        
        mac = pkt[Ether].src.lower()
        if int(mac[:2], 16) & 1:                       # multicast/broadcast source
            return
        widx = int((ts - self.t0) // self.window) if self.window and self.window > 0 else 0
        d = self.devices.get((mac, widx))
        if d is None:
            d = self.devices[(mac, widx)] = _new(mac, self.session, widx, self.t0)
        d["first_ts"] = ts if d["first_ts"] is None else d["first_ts"]
        d["last_ts"] = ts
        d["n_pkts"] += 1
        d["bytes"] += len(pkt)
        b = int((ts - self.t0) // 5)                       # activity timeline, 5 s bins
        d["act"][b] = d["act"].get(b, 0) + 1

        if ARP in pkt:
            d["arp_pkts"] += 1
            psrc = pkt[ARP].psrc
            if psrc and psrc != "0.0.0.0":
                _add(d["ips"], psrc, 5)
            return
        if IPv6 in pkt and IP not in pkt:
            d["other_pkts"] += 1
            return
        if IP not in pkt:
            d["other_pkts"] += 1
            return

        ip = pkt[IP]
        if ip.src != "0.0.0.0":
            _add(d["ips"], ip.src, 5)
        # TTL only from unicast packets (+ DHCP). Multicast like mDNS is always TTL 255
        # and SSDP uses tiny values, which would poison the OS guess.
        try:
            first_octet = int(ip.dst.split(".")[0])
        except ValueError:
            first_octet = 0
        if (first_octet < 224 or BOOTP in pkt) and len(d["ttl_samples"]) < 300:
            d["ttl_samples"].append(int(ip.ttl))
        try:   # a device whose frames carry MANY public source IPs is forwarding = gateway
            if first_octet < 224 and not ipaddress.ip_address(ip.src).is_private:
                _add(d["ext_ips"], ip.src, 20)
        except ValueError:
            pass

        # ---------------- UDP
        if UDP in pkt:
            udp = pkt[UDP]
            sp, dp = udp.sport, udp.dport
            if BOOTP in pkt and DHCP in pkt:
                d["dhcp_pkts"] += 1
                opts = {o[0]: o[1] for o in pkt[DHCP].options if isinstance(o, tuple) and len(o) >= 2}
                mt = opts.get("message-type")
                _add(d["dhcp_msgtypes"], int(mt) if isinstance(mt, int) else None, 10)
                if pkt[BOOTP].op == 2 or mt in (2, 5, 6):
                    d["is_dhcp_server"] = True
                else:
                    prl = opts.get("param_req_list")
                    if prl and not d["dhcp_opt55"]:
                        d["dhcp_opt55"] = [int(x) for x in prl]
                    if opts.get("hostname") and not d["dhcp_hostname"]:
                        d["dhcp_hostname"] = _txt(opts["hostname"])
                    if opts.get("vendor_class_id") and not d["dhcp_vendor_class"]:
                        d["dhcp_vendor_class"] = _txt(opts["vendor_class_id"])
            elif 5353 in (sp, dp):
                d["mdns_pkts"] += 1
                dns = _dns_of(pkt)
                if dns is not None:
                    for q in _iter_rr(dns.qd):
                        _add(d["mdns_q"], _name(getattr(q, "qname", b"")))
                    for sect in (dns.an, dns.ar):
                        for rr in _iter_rr(sect):
                            _add(d["mdns_adv"], _name(getattr(rr, "rrname", b"")))
                            if getattr(rr, "type", None) == 12:      # PTR
                                rd = rr.rdata
                                rd = rd[0] if isinstance(rd, list) and rd else rd
                                _add(d["mdns_adv"], _name(rd))
            elif 1900 in (sp, dp):
                d["ssdp_pkts"] += 1
                for item in _ssdp_info(bytes(udp.payload)):
                    _add(d["ssdp"], item, 20)
            elif dp == 53:
                d["dns_pkts"] += 1
                dns = _dns_of(pkt)
                if dns is not None:
                    for q in _iter_rr(dns.qd):
                        n = _name(getattr(q, "qname", b""))
                        if n:
                            _bump(d["dns_counts"], n)
            elif dp == 853:
                d["dot_pkts"] += 1
            elif dp == 443:
                d["quic_pkts"] += 1
            else:
                d["other_pkts"] += 1
            return

        # ---------------- TCP
        if TCP in pkt:
            tcp = pkt[TCP]
            payload = bytes(tcp.payload)
            if tcp.dport == 443:
                d["tls_pkts"] += 1
                sni = parse_sni(payload) if payload else None
                if sni:
                    _bump(d["sni_counts"], sni)
            elif tcp.dport in (80, 8080):
                d["http_pkts"] += 1
                if payload.startswith(HTTP_METHODS):
                    host, ua = _http_info(payload)
                    if host:
                        _bump(d["http_host_counts"], host)
                    _add(d["http_ua"], ua, 5)
            elif tcp.dport in CLEARTEXT_PORTS:
                d["cleartext_other_pkts"] += 1
                _add(d["cleartext_protocols"], CLEARTEXT_PORTS[tcp.dport])
            else:
                d["other_pkts"] += 1
            return

        d["other_pkts"] += 1


def extract_pcap(path, window: float = 0, session: str | None = None):
    """Return a list of per-device records (one per MAC, or per MAC+time-window)."""
    path = Path(path)
    col = Collector(session or path.stem, window)
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            col.feed(pkt)
    return col.records()


def extract_many(paths, window: float = 0):
    recs = []
    for p in paths:
        recs.extend(extract_pcap(p, window))
    return recs


def merge_records(recs):
    """Merge several records of the SAME MAC (windows / sessions) into one."""
    base = _new(recs[0]["mac"], ",".join(sorted({r["session"] for r in recs})), 0,
                min(r["capture_start"] for r in recs if r["capture_start"] is not None))
    for r in recs:
        for f in COUNT_FIELDS:
            base[f] += r[f]
        for f in LIST_FIELDS:
            for v in r[f]:
                _add(base[f], v, 80)
        for f in DICT_FIELDS:
            for k, v in r[f].items():
                _bump(base[f], k, v)
        base["ttl_samples"] = (base["ttl_samples"] + r["ttl_samples"])[:600]
        for f in ("dhcp_hostname", "dhcp_vendor_class"):
            base[f] = base[f] or r[f]
        base["dhcp_opt55"] = base["dhcp_opt55"] or r["dhcp_opt55"]
        base["is_dhcp_server"] = base["is_dhcp_server"] or r["is_dhcp_server"]
        if r["first_ts"] is not None:
            base["first_ts"] = r["first_ts"] if base["first_ts"] is None else min(base["first_ts"], r["first_ts"])
        if r["last_ts"] is not None:
            base["last_ts"] = r["last_ts"] if base["last_ts"] is None else max(base["last_ts"], r["last_ts"])
    base["act"] = dict(max(recs, key=lambda r: r["n_pkts"])["act"])
    return finalize(base)
