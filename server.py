"""NetPrint backend (FastAPI). Run:  python run.py   -> http://localhost:8000"""
from __future__ import annotations

import csv
import os
import re
from collections import defaultdict
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from fp import baseline as B
from fp import config as C
from fp import model as M
from fp import privacy as P
from fp.extract import extract_many, merge_records
from fp.cache import cached_extract
from fp.live import engine, find_tool, list_interfaces, list_wireshark_interfaces
from fp.naming import identify
from fp.pipeline import find_pcaps, load_labels

app = FastAPI(title="NetPrint")
DIST = C.ROOT / "web" / "dist"
_cache: dict = {}

# ---------------------------------------------------------------- helpers
def source_dir(source: str) -> Path:
    return C.SAMPLE_DIR / "captures" if source == "sample" else C.CAPTURES_DIR


def labels_file(source: str) -> Path:
    return C.SAMPLE_DIR / "labels.csv" if source == "sample" else C.LABELS_PATH


def paths_for(source: str, files: str = ""):
    ps = find_pcaps(source_dir(source))
    if files:
        want = {f for f in files.split("|") if f}
        ps = [p for p in ps if p.name in want]
    extra = C.SAMPLE_DIR / "new_device_session.pcap"
    if source == "sample" and extra.exists():
        ps.append(extra)
    return ps


def upsert_label(path: Path, mac: str, name: str, category: str):
    rows = {}
    if path.exists():
        with open(path, newline="", encoding="utf-8-sig") as fh:
            for r in csv.DictReader(fh):
                rows[r["mac"].lower()] = r
    rows[mac.lower()] = {"mac": mac.lower(), "name": name, "category": category}
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["mac", "name", "category"])
        w.writeheader()
        w.writerows(rows.values())


def spark(act: dict, n=48):
    if not act:
        return []
    top = max(act) + 1
    size = max(1, -(-top // n))
    out = [0] * (-(-top // size))
    for b, c in act.items():
        out[int(b) // size] += c
    return out


def analyze_source(source: str, threshold: float, files: str = ""):
    paths = paths_for(source, files)
    stamp = (source, threshold,
             tuple((str(p), p.stat().st_mtime) for p in paths),
             C.MODEL_PATH.stat().st_mtime if C.MODEL_PATH.exists() else 0,
             C.BASELINE_PATH.stat().st_mtime if C.BASELINE_PATH.exists() else 0,
             labels_file(source).stat().st_mtime if labels_file(source).exists() else 0)
    if _cache.get("stamp") == stamp:
        return _cache["data"]

    per_capture = [r for p in paths for r in cached_extract(p)]
    data = make_payload(source, per_capture, threshold, files=[{"name": p.name, "size": p.stat().st_size} for p in paths])
    _cache.update(stamp=stamp, data=data)
    return data


_bundle = {"m": None, "b": None}


def get_bundle():
    m = C.MODEL_PATH.stat().st_mtime if C.MODEL_PATH.exists() else 0
    if _bundle["m"] != m:
        _bundle.update(m=m, b=M.load_model() if m else None)
    return _bundle["b"]


def make_payload(source, per_capture, threshold, files=(), live=False):
    """Records -> JSON for the UI (shared by file mode and live mode)."""
    by_mac = defaultdict(list)
    for r in per_capture:
        by_mac[r["mac"]].append(r)
    merged = [merge_records(v) for v in by_mac.values()]
    bundle = get_bundle()
    base = B.load()
    _, names = load_labels(labels_file(source))
    cats, _ = load_labels(labels_file(source))

    devices, gateway = [], None
    for r in merged:
        c = M.classify(r, bundle, threshold)
        p = P.score(r)
        mac = r["mac"]
        auto = identify(r, c["category"], c["best_guess"], c["confidence"])
        label_name = names.get(mac) or base.get(mac, {}).get("name") or ""
        top = lambda d, k=14: sorted(d.items(), key=lambda kv: -kv[1])[:k]
        dev = {
            "mac": mac, "name": label_name or auto[0], "kind": auto[1], "named": bool(label_name),
            "vendor": r["vendor"], "randomized": r["randomized_mac"], "ttl": r["ttl_init"],
            "ips": r["ips"][:3], "category": c["category"], "best_guess": c["best_guess"],
            "confidence": c["confidence"], "ml_conf": c["ml_conf"], "rule_conf": c["rule_conf"],
            "reasons": c["reasons"], "known": mac in base, "true_label": cats.get(mac, ""),
            "packets": r["n_pkts"], "bytes": r["bytes"], "privacy": p, "activity": spark(r["act"]),
            "features": {"hostname": r["dhcp_hostname"], "vendor_class": r["dhcp_vendor_class"],
                         "opt55": r["dhcp_opt55"], "mdns": r["mdns_adv"][:8], "mdns_q": r["mdns_q"][:8],
                         "ssdp": r["ssdp"][:4], "dns": top(r["dns_counts"]), "sni": top(r["sni_counts"], 10),
                         "http": top(r["http_host_counts"], 6),
                         "proto": {k: r[k + "_pkts"] for k in ("tls", "quic", "dns", "http", "mdns", "ssdp", "arp", "dhcp")}},
        }
        if c["category"] == C.INFRA:
            gateway = gateway or mac
        devices.append(dev)
    devices.sort(key=lambda d: (d["category"] == C.INFRA, -d["packets"]))

    clients = [d for d in devices if d["category"] != C.INFRA]
    alerts = []
    if base:
        for u in B.find_unknown(per_capture, base):
            d = next((x for x in devices if x["mac"] == u["mac"]), None)
            if d and d["category"] != C.INFRA:
                alerts.append({"mac": u["mac"], "name": d["name"], "category": d["category"],
                               "confidence": d["confidence"], "delay_s": u["detection_delay_s"],
                               "capture": u["session"], "randomized": u["randomized_mac"],
                               "reasons": d["reasons"]})
    ev = None
    if C.EVAL_JSON.exists():
        import json
        ev = json.loads(C.EVAL_JSON.read_text())
    spans = defaultdict(lambda: [1e18, 0])
    for r in per_capture:
        sp = spans[r["session"]]
        sp[0] = min(sp[0], r["capture_start"] or 1e18)
        sp[1] = max(sp[1], r["last_ts"] or 0)
    seconds = max((b - a for a, b in spans.values() if b), default=0)
    data = {
        "source": source, "model": "hybrid" if bundle else "rules",
        "files": list(files),
        "devices": devices, "alerts": alerts, "eval": ev, "gateway": gateway,
        "stats": {"devices": len(clients), "known": sum(d["known"] for d in clients),
                  "unknown": len(alerts), "uncertain": sum(d["category"] == C.UNCERTAIN for d in clients),
                  "baseline": len(base), "packets": sum(d["packets"] for d in devices),
                  "avg_privacy": round(sum(d["privacy"]["privacy_score"] for d in clients) / len(clients), 1) if clients else 0,
                  "seconds": round(seconds)},
        "categories": C.CATEGORIES,
    }
    return data


# ---------------------------------------------------------------- API
@app.get("/api/live/interfaces")
def live_interfaces(backend: str = "direct"):
    if backend == "wireshark":
        return list_wireshark_interfaces()
    return list_interfaces()


@app.get("/api/live/wireshark-status")
def wireshark_status():
    return {"dumpcap": find_tool("dumpcap"), "wireshark": find_tool("wireshark")}


@app.post("/api/live/open-wireshark")
def open_wireshark(b: dict):
    import subprocess
    ws = find_tool("wireshark")
    if not ws:
        raise HTTPException(400, "Wireshark.exe not found. Set WIRESHARK_DIR or install Wireshark.")
    subprocess.Popen([ws, "-i", str(b.get("iface", "")), "-k"])
    return {"ok": True}


class LiveStart(BaseModel):
    iface: str
    save: bool = True
    backend: str = "direct"


@app.post("/api/live/start")
def live_start(b: LiveStart):
    engine.start(b.iface, b.save, b.backend)
    return engine.meta()


@app.post("/api/live/stop")
def live_stop():
    engine.stop()
    return engine.meta()


@app.post("/api/live/clear")
def live_clear():
    engine.clear()
    return engine.meta()


@app.get("/api/live/state")
def live_state(threshold: float = C.DEFAULT_THRESHOLD):
    meta = engine.meta()
    payload = make_payload("captures", engine.records(), threshold, live=True)
    engine.track(payload["devices"], payload["stats"]["baseline"])
    payload["stats"]["seconds"] = meta["elapsed"]
    payload["live"] = dict(meta, events=list(engine.events))
    return payload


@app.post("/api/live/trust")
def live_trust():
    base = B.load()
    for r in engine.records():
        if r["mac"] not in base:
            B.add(base, r["mac"], r.get("dhcp_hostname", ""), "")
    B.save(base)
    return {"ok": True}


@app.get("/api/overview")
def overview(source: str = "captures", threshold: float = C.DEFAULT_THRESHOLD, files: str = ""):
    return analyze_source(source, threshold, files)


class Label(BaseModel):
    source: str = "captures"
    mac: str
    name: str = ""
    category: str = ""
    known: bool = True


@app.post("/api/label")
def label(b: Label):
    if b.category and b.category not in C.CATEGORIES:
        raise HTTPException(400, f"category must be one of {C.CATEGORIES}")
    if b.name or b.category:
        old_cat, _ = load_labels(labels_file(b.source))
        upsert_label(labels_file(b.source), b.mac, b.name, b.category or old_cat.get(b.mac.lower(), ""))
    if b.known:
        base = B.load()
        B.save(B.add(base, b.mac, b.name, b.category))
    return {"ok": True}


class Act(BaseModel):
    source: str = "captures"
    action: str


@app.post("/api/baseline")
def baseline(b: Act):
    if b.action == "clear":
        B.save({})
    elif b.action == "trust_all":
        cats, names = load_labels(labels_file(b.source))
        recs = extract_many(paths_for(b.source))
        base = B.init_from_records(recs, cats, names)
        B.save(base)
    else:
        raise HTTPException(400, "unknown action")
    return {"ok": True}


class Train(BaseModel):
    source: str = "captures"
    window: float = 0
    threshold: float = C.DEFAULT_THRESHOLD


@app.post("/api/train")
def train(b: Train):
    cats, _ = load_labels(labels_file(b.source))
    if not cats:
        raise HTTPException(400, "No labeled devices yet. Open a device and give it a name + category first.")
    paths = paths_for(b.source)
    window = b.window or (30 if len(paths) < 2 else 0)
    try:
        ev = M.train(extract_many(paths, window=window), cats, b.threshold)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return ev


@app.post("/api/upload")
async def upload(files: list[UploadFile] = File(...)):
    C.CAPTURES_DIR.mkdir(exist_ok=True)
    saved = []
    for f in files:
        name = re.sub(r"[^A-Za-z0-9._-]", "_", f.filename or "upload.pcap")
        if not name.lower().endswith((".pcap", ".pcapng", ".cap")):
            raise HTTPException(400, "Only .pcap / .pcapng files")
        with open(C.CAPTURES_DIR / name, "wb") as out:
            while chunk := await f.read(1 << 20):
                out.write(chunk)
        saved.append(name)
    return {"saved": saved}


@app.get("/api/captures")
def list_captures():
    return [{"name": p.name, "size": p.stat().st_size} for p in find_pcaps(C.CAPTURES_DIR)]


@app.delete("/api/captures/{name}")
def delete_capture(name: str):
    p = C.CAPTURES_DIR / Path(name).name
    if p.is_file():
        p.unlink()
    return {"ok": True}


if DIST.exists() and os.environ.get("NETPRINT_AGENT_MODE") != "1":
    app.mount("/", StaticFiles(directory=DIST, html=True), name="web")
elif not DIST.exists() and os.environ.get("NETPRINT_AGENT_MODE") != "1":
    @app.get("/", response_class=HTMLResponse)
    def _missing():
        return "<h3>web/dist not found - see README (cd web && npm install && npm run build)</h3>"
