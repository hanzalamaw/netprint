"""High-level helpers shared by the CLI scripts and the dashboard."""
from __future__ import annotations

import csv
from collections import defaultdict
from pathlib import Path

import pandas as pd

from . import baseline as B
from . import config as C
from . import model as M
from . import privacy as P
from .extract import extract_many, merge_records


def find_pcaps(directory) -> list[Path]:
    d = Path(directory)
    return sorted([p for p in d.glob("*") if p.suffix.lower() in (".pcap", ".pcapng", ".cap")])


def load_labels(path) -> dict:
    """labels.csv columns: mac,name,category -> ({mac: category}, {mac: name})"""
    cats, names = {}, {}
    p = Path(path)
    if not p.is_file():
        return cats, names
    with open(p, newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            mac = (row.get("mac") or "").strip().lower().replace("-", ":")
            if mac:
                cats[mac] = (row.get("category") or "").strip().lower()
                names[mac] = (row.get("name") or "").strip()
    return cats, names


def analyze(pcaps, threshold=C.DEFAULT_THRESHOLD, labels_path=None, baseline=None, bundle="auto"):
    """pcap files -> (inventory DataFrame, merged records, per-capture records)."""
    per_capture = extract_many(pcaps, window=0)
    by_mac = defaultdict(list)
    for r in per_capture:
        by_mac[r["mac"]].append(r)
    merged = [merge_records(v) for v in by_mac.values()]
    if bundle == "auto":
        bundle = M.load_model()
    baseline = B.load() if baseline is None else baseline
    _, names = load_labels(labels_path) if labels_path else ({}, {})

    rows = []
    for r in merged:
        c = M.classify(r, bundle, threshold)
        p = P.score(r)
        rows.append({
            "mac": r["mac"],
            "name": names.get(r["mac"]) or baseline.get(r["mac"], {}).get("name") or r["dhcp_hostname"] or "",
            "vendor": r["vendor"], "randomized_mac": r["randomized_mac"],
            "hostname": r["dhcp_hostname"], "ttl_init": r["ttl_init"],
            "category": c["category"], "confidence": c["confidence"], "best_guess": c["best_guess"],
            "reasons": " | ".join(c["reasons"]), "ips": ", ".join(r["ips"]),
            "packets": r["n_pkts"], "known": r["mac"] in baseline,
            "privacy_score": p["privacy_score"], "privacy_band": p["privacy_band"],
        })
    df = pd.DataFrame(rows)
    if not df.empty:
        df = df.sort_values(["known", "category", "mac"]).reset_index(drop=True)
    return df, merged, per_capture
