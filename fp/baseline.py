"""Known-device baseline + unknown-device detection."""
from __future__ import annotations

import json
from datetime import datetime

from . import config as C


def load(path=C.BASELINE_PATH) -> dict:
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def save(data: dict, path=C.BASELINE_PATH):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2))


def add(baseline: dict, mac: str, name="", category=""):
    baseline[mac.lower()] = {"name": name, "category": category,
                             "added": datetime.now().isoformat(timespec="seconds")}
    return baseline


def init_from_records(recs, labels=None, names=None) -> dict:
    labels, names = labels or {}, names or {}
    base = {}
    for r in recs:
        add(base, r["mac"], names.get(r["mac"], r.get("dhcp_hostname", "")), labels.get(r["mac"], ""))
    return base


def find_unknown(recs, baseline: dict):
    """Return one entry per MAC not in the baseline, with how fast it was spotted.

    detection_delay_s = seconds from the start of the capture to the device's first packet.
    """
    seen = {}
    for r in recs:
        if r["mac"] in baseline:
            continue
        delay = r.get("first_seen_offset")
        cur = seen.get(r["mac"])
        if cur is None or (delay is not None and (cur["detection_delay_s"] is None or delay < cur["detection_delay_s"])):
            seen[r["mac"]] = {"mac": r["mac"], "session": r["session"], "detection_delay_s": delay,
                              "vendor": r.get("vendor", ""), "randomized_mac": r.get("randomized_mac", False)}
    return list(seen.values())
