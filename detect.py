"""Known-device baseline + unknown-device alerts.

  python detect.py --init-baseline --captures captures      # mark every device seen so far as KNOWN
  python detect.py --pcap captures/new.pcap                 # flag devices NOT in the baseline
  python detect.py --approve aa:bb:cc:dd:ee:ff --name "Dad phone" --category smartphone
  python detect.py --show
"""
import argparse
import json
import sys
from datetime import datetime

from fp import baseline as B
from fp import config as C
from fp import model as M
from fp.extract import extract_many, merge_records
from fp.pipeline import find_pcaps, load_labels


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--init-baseline", action="store_true")
    ap.add_argument("--captures", help="folder (used with --init-baseline)")
    ap.add_argument("--labels", default=None, help="optional labels.csv to store names/categories in the baseline")
    ap.add_argument("--pcap", nargs="*", default=[], help="capture(s) to check against the baseline")
    ap.add_argument("--approve", help="MAC to add to the baseline")
    ap.add_argument("--name", default="")
    ap.add_argument("--category", default="")
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--threshold", type=float, default=C.DEFAULT_THRESHOLD)
    a = ap.parse_args()

    base = B.load()
    if a.show:
        print(json.dumps(base, indent=2) if base else "(baseline empty)")
        return
    if a.approve:
        B.save(B.add(base, a.approve, a.name, a.category))
        print(f"Added {a.approve.lower()} to baseline ({len(base)} devices).")
        return
    if a.init_baseline:
        pcaps = find_pcaps(a.captures) if a.captures else []
        if not pcaps:
            sys.exit("Give --captures FOLDER with at least one capture")
        cats, names = load_labels(a.labels) if a.labels else ({}, {})
        recs = extract_many(pcaps)
        B.save(B.init_from_records(recs, cats, names))
        print(f"Baseline created with {len({r['mac'] for r in recs})} devices -> {C.BASELINE_PATH}")
        return

    if not a.pcap:
        sys.exit("Nothing to do. Use --init-baseline, --pcap FILE, --approve MAC or --show")
    if not base:
        sys.exit("Baseline is empty. Run: python detect.py --init-baseline --captures <folder>")

    recs = extract_many(a.pcap)
    unknown = B.find_unknown(recs, base)
    bundle = M.load_model()
    if not unknown:
        print("OK - every device in this capture is in the baseline.")
        return
    print(f"\n!!! {len(unknown)} UNKNOWN DEVICE(S) !!!\n")
    alerts = []
    for u in unknown:
        mine = [r for r in recs if r["mac"] == u["mac"]]
        c = M.classify(merge_records(mine), bundle, a.threshold)
        u.update({"predicted_category": c["category"], "confidence": c["confidence"],
                  "reasons": c["reasons"], "time": datetime.now().isoformat(timespec="seconds")})
        alerts.append(u)
        print(f"  MAC {u['mac']}   vendor: {u['vendor'] or '(randomized/unknown)'}")
        print(f"     predicted: {c['category']}  (confidence {c['confidence']:.0%}, best guess '{c['best_guess']}')")
        print(f"     first packet {u['detection_delay_s']} s after capture start (detection time)")
        for r in c["reasons"]:
            print(f"       - {r}")
        if u["randomized_mac"]:
            print("     note: randomized MAC - could be a KNOWN phone that rotated its address")
    C.OUTPUT_DIR.mkdir(exist_ok=True)
    old = []
    if C.ALERTS_JSON.exists():
        try:
            old = json.loads(C.ALERTS_JSON.read_text())
        except Exception:
            pass
    C.ALERTS_JSON.write_text(json.dumps(old + alerts, indent=2))
    print(f"\nAlerts saved to {C.ALERTS_JSON}. If a device is yours: python detect.py --approve <MAC>")


if __name__ == "__main__":
    main()
