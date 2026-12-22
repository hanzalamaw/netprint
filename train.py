"""Train + evaluate the classifier.

  python train.py --captures captures --labels labels.csv
  python train.py --captures sample_data/captures --labels sample_data/labels.csv   (demo)

Options:
  --window 60   split every capture into 60-second windows -> more training rows per device
"""
import argparse
import json
import sys

from fp import config as C
from fp.extract import extract_many
from fp.model import train
from fp.pipeline import find_pcaps, load_labels


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--captures", default=str(C.CAPTURES_DIR), help="folder with .pcap/.pcapng files")
    ap.add_argument("--labels", default=str(C.LABELS_PATH), help="labels.csv (mac,name,category)")
    ap.add_argument("--window", type=float, default=0, help="seconds per window (0 = one row per capture file)")
    ap.add_argument("--threshold", type=float, default=C.DEFAULT_THRESHOLD)
    a = ap.parse_args()

    pcaps = find_pcaps(a.captures)
    if not pcaps:
        sys.exit(f"No .pcap/.pcapng files found in {a.captures}")
    labels, _ = load_labels(a.labels)
    if not labels:
        sys.exit(f"No labels loaded from {a.labels} (need columns: mac,name,category)")
    bad = {v for v in labels.values()} - set(C.CATEGORIES)
    if bad:
        print(f"[!] Unexpected categories in labels: {bad}  (expected {C.CATEGORIES})")

    print(f"Reading {len(pcaps)} capture(s)...")
    recs = extract_many(pcaps, window=a.window)
    seen = {r["mac"] for r in recs}
    print(f"  {len(recs)} device-records, {len(seen)} unique MACs")
    missing = set(labels) - seen
    if missing:
        print(f"[!] Labeled but never seen in captures: {sorted(missing)}")

    ev = train(recs, labels, threshold=a.threshold)
    print("\n=== RESULTS ===")
    print("Method          :", ev["method"])
    print(f"Records/Devices : {ev['n_records']} / {ev['n_devices']}   class counts: {ev['class_counts']}")
    if "accuracy_hybrid" in ev:
        print(f"Accuracy hybrid : {ev['accuracy_hybrid']:.1%}   (ML only {ev['accuracy_ml_only']:.1%}, rules only {ev['accuracy_rules_only']:.1%})")
        print(f"Uncertain rate  : {ev['uncertain_rate']:.1%} at threshold {a.threshold}")
        print("\nPer-class precision / recall / F1:")
        for c in ev["classes"]:
            r = ev["report"][c]
            print(f"  {c:<11} P={r['precision']:.2f} R={r['recall']:.2f} F1={r['f1-score']:.2f} (n={int(r['support'])})")
        print("\nConfusion matrix (rows=actual, cols=predicted):", ev["classes"])
        for c, row in zip(ev["classes"], ev["confusion_matrix"]):
            print(f"  {c:<11}", row)
        print(f"\nSaved: {C.MODEL_PATH}\n       {C.EVAL_JSON}\n       {C.EVAL_PNG}")
    else:
        print("[!]", ev.get("warning"))


if __name__ == "__main__":
    main()
