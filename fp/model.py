"""Hybrid classifier = explainable rules + RandomForest on token features."""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import LeaveOneGroupOut, StratifiedKFold
from sklearn.pipeline import make_pipeline

from . import config as C
from .rules import evaluate as rule_eval
from .tokens import build_tokens


def make_model():
    return make_pipeline(
        CountVectorizer(token_pattern=r"\S+", binary=True, lowercase=False),
        RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42),
    )


def _text(rec):
    return " ".join(build_tokens(rec))


def blend(ml: dict, rules: dict) -> dict:
    """Combine ML probabilities with rule evidence. Rules get up to 50% say."""
    cats = sorted(set(ml) | set(rules) | set(C.CATEGORIES)) if (ml or rules) else []
    if not cats:
        return {}
    rule_sum = sum(rules.values())
    if rule_sum > 0:
        rp = {c: rules.get(c, 0.0) / rule_sum for c in cats}
        bw = 0.5 * max(rules.values())
    else:
        rp, bw = {c: 0.0 for c in cats}, 0.0
    if not ml:                                   # no trained model -> rules only
        # confidence = rule strength x share of evidence (a weak lone rule is NOT 100%)
        return {c: rules.get(c, 0.0) * rp[c] for c in cats} if rule_sum > 0 else {}
    return {c: (1 - bw) * ml.get(c, 0.0) + bw * rp[c] for c in cats}


def ml_proba(bundle, rec) -> dict:
    if not bundle:
        return {}
    pipe = bundle["pipeline"]
    probs = pipe.predict_proba([_text(rec)])[0]
    return {c: float(p) for c, p in zip(pipe.classes_, probs)}


def classify(rec, bundle=None, threshold=C.DEFAULT_THRESHOLD) -> dict:
    """Classify ONE (merged) device record -> dict with category/confidence/reasons."""
    if rec.get("is_dhcp_server") or len(rec.get("ext_ips", [])) >= 3:
        why = ("Answers DHCP requests (router / AP)" if rec.get("is_dhcp_server")
               else "Frames carry many public source IPs = forwards internet traffic (gateway / hotspot host)")
        return {"category": C.INFRA, "best_guess": C.INFRA, "confidence": 1.0,
                "ml_conf": None, "rule_conf": None, "reasons": [why]}
    toks = build_tokens(rec)
    rscores, rreasons = rule_eval(toks)
    ml = ml_proba(bundle, rec)
    final = blend(ml, rscores)
    if not final:
        return {"category": C.UNCERTAIN, "best_guess": "", "confidence": 0.0,
                "ml_conf": None, "rule_conf": None, "reasons": ["No usable fingerprint signals"]}
    best = max(final, key=final.get)
    conf = float(final[best])
    return {"category": best if conf >= threshold else C.UNCERTAIN,
            "best_guess": best, "confidence": round(conf, 3),
            "ml_conf": round(ml.get(best, 0.0), 3) if ml else None,
            "rule_conf": round(rscores.get(best, 0.0), 3) if rscores else 0.0,
            "reasons": rreasons.get(best, []) or (["Learned from training data (no explicit rule matched)"] if ml else [])}


def load_model(path=C.MODEL_PATH):
    try:
        return joblib.load(path)
    except Exception:
        return None


# ------------------------------------------------------------------ training
def _splits(n, y, groups):
    ug = sorted(set(groups))
    if len(ug) >= 2:
        return list(LeaveOneGroupOut().split(np.zeros(n), y, groups)), \
            f"Leave-one-session-out ({len(ug)} capture sessions) - honest test: each session is unseen"
    minc = min(Counter(y).values())
    if minc >= 2:
        k = min(5, minc)
        return list(StratifiedKFold(k, shuffle=True, random_state=42).split(np.zeros(n), y)), \
            f"Stratified {k}-fold on time windows (WARNING: windows of the same device leak between folds -> optimistic; capture more sessions)"
    return None, "Not enough data for cross-validation"


def train(recs, labels: dict, threshold=C.DEFAULT_THRESHOLD, save=True):
    """recs: per-session/window records. labels: {mac: category}. Returns eval dict."""
    rows = [r for r in recs if r["mac"] in labels and not r.get("is_dhcp_server") and len(r.get("ext_ips", [])) < 3]
    if len(rows) < 4:
        raise ValueError(f"Only {len(rows)} labeled records found - check that MACs in labels.csv match the captures.")
    y = [labels[r["mac"]] for r in rows]
    groups = [r["session"] for r in rows]
    X = [_text(r) for r in rows]
    classes = sorted(set(y))
    if len(classes) < 2:
        raise ValueError(f"Only one category labeled ({classes[0]}). Label devices from at least 2 different categories to train.")

    splits, method = _splits(len(rows), y, groups)
    ev = {"method": method, "n_records": len(rows), "n_devices": len({r["mac"] for r in rows}),
          "classes": classes, "class_counts": dict(Counter(y)), "threshold": threshold,
          "trained_at": datetime.now().isoformat(timespec="seconds")}

    if splits:
        y_arr = np.array(y)
        pred_h, pred_m, pred_r = np.empty(len(y), object), np.empty(len(y), object), np.empty(len(y), object)
        conf_h = np.zeros(len(y))
        for tr, te in splits:
            pipe = make_model().fit([X[i] for i in tr], y_arr[tr])
            for i in te:
                probs = pipe.predict_proba([X[i]])[0]
                ml = dict(zip(pipe.classes_, map(float, probs)))
                rs, _ = rule_eval(build_tokens(rows[i]))
                fin = blend(ml, rs)
                pred_h[i] = max(fin, key=fin.get)
                conf_h[i] = fin[pred_h[i]]
                pred_m[i] = max(ml, key=ml.get)
                pred_r[i] = max(rs, key=rs.get) if rs else "none"
        ev["accuracy_hybrid"] = round(float(accuracy_score(y, pred_h)), 4)
        ev["accuracy_ml_only"] = round(float(accuracy_score(y, pred_m)), 4)
        ev["accuracy_rules_only"] = round(float(accuracy_score(y, pred_r)), 4)
        ev["uncertain_rate"] = round(float((conf_h < threshold).mean()), 4)
        ev["report"] = classification_report(y, pred_h, labels=classes, output_dict=True, zero_division=0)
        ev["confusion_matrix"] = confusion_matrix(y, pred_h, labels=classes).tolist()
    else:
        ev["warning"] = method

    final = make_model().fit(X, y)
    if save:
        C.MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"pipeline": final, "classes": list(final.classes_),
                     "trained_at": ev["trained_at"], "n_records": len(rows)}, C.MODEL_PATH)
        C.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        C.EVAL_JSON.write_text(json.dumps(ev, indent=2))
        if "confusion_matrix" in ev:
            plot_confusion(ev, C.EVAL_PNG)
    return ev


def plot_confusion(ev, path=None):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    cm, labels = np.array(ev["confusion_matrix"]), ev["classes"]
    fig, ax = plt.subplots(figsize=(5.5, 4.5))
    ax.imshow(cm, cmap="Blues")
    ax.set_xticks(range(len(labels)), labels, rotation=30, ha="right")
    ax.set_yticks(range(len(labels)), labels)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title(f"Confusion matrix (accuracy {ev['accuracy_hybrid']:.0%})")
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax.text(j, i, int(cm[i, j]), ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black")
    fig.tight_layout()
    if path:
        fig.savefig(path, dpi=150)
    return fig
