"""Build the device inventory (category + confidence + privacy score) from captures.

  python classify.py --captures captures
  python classify.py --pcap captures/session1.pcap --labels labels.csv   (labels only used for display names)
"""
import argparse
import json
import sys

import pandas as pd

from fp import config as C
from fp import privacy as P
from fp.pipeline import analyze, find_pcaps


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--captures", help="folder of capture files")
    ap.add_argument("--pcap", nargs="*", default=[], help="one or more capture files")
    ap.add_argument("--labels", default=None, help="optional labels.csv, used ONLY for display names")
    ap.add_argument("--threshold", type=float, default=C.DEFAULT_THRESHOLD)
    a = ap.parse_args()

    pcaps = list(a.pcap) + (find_pcaps(a.captures) if a.captures else [])
    if not pcaps:
        sys.exit("Give --captures FOLDER or --pcap FILE")
    df, merged, _ = analyze(pcaps, a.threshold, labels_path=a.labels)
    pd.set_option("display.width", 220, "display.max_columns", 20, "display.max_colwidth", 60)
    print(df[["mac", "name", "vendor", "randomized_mac", "ttl_init", "category", "confidence",
              "privacy_score", "privacy_band"]].to_string(index=False))
    C.OUTPUT_DIR.mkdir(exist_ok=True)
    df.to_csv(C.OUTPUT_DIR / "inventory.csv", index=False)
    priv = {r["mac"]: P.score(r) for r in merged}
    (C.OUTPUT_DIR / "privacy.json").write_text(json.dumps(priv, indent=2))
    print(f"\nSaved {C.OUTPUT_DIR / 'inventory.csv'} and privacy.json")
    if not C.MODEL_PATH.exists():
        print("[i] No trained model yet - results use rules only. Run train.py for the hybrid model.")


if __name__ == "__main__":
    main()
