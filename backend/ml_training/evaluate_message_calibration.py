"""Evaluate message ML model and unified risk-fusion engine on held-out and transactional sets."""

from __future__ import annotations

import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_recall_fscore_support,
)

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.ml.predictor import predict_message_ml  # noqa: E402
from app.services.message_analyzer import analyze_message_urls  # noqa: E402
from app.services.risk_scorer import fuse_message_and_url_risk  # noqa: E402

URL_RE = re.compile(r"(?:https?://|www\.)[^\s]+", re.IGNORECASE)
LABELS = ["Legitimate", "Phishing", "Spam"]


def _inspect_train_url_bias() -> dict:
    train_counts: Counter[str] = Counter()
    train_url_counts: Counter[str] = Counter()
    with (BACKEND_DIR / "data" / "processed" / "messages" / "train.csv").open(
        "r", encoding="utf-8"
    ) as f:
        for r in csv.DictReader(f):
            train_counts[r["label"]] += 1
            if URL_RE.search(r["text"]):
                train_url_counts[r["label"]] += 1
    return {
        k: {
            "total": train_counts[k],
            "with_url": train_url_counts[k],
            "pct_with_url": round(train_url_counts[k] / max(1, train_counts[k]) * 100, 2),
        }
        for k in sorted(train_counts)
    }


def evaluate_csv(csv_path: Path) -> dict:
    with csv_path.open("r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    y_true: list[str] = []
    y_pred: list[str] = []
    probs_list: list[list[float]] = []
    records: list[dict] = []

    for r in rows:
        p = predict_message_ml(r["text"])
        a = analyze_message_urls(r["text"])
        fused = fuse_message_and_url_risk(
            url_risk_score=a.overall_risk_score,
            ml_msg_pred=p,
            message_text=r["text"],
        )
        y_true.append(r["label"])
        y_pred.append(p.prediction)
        probs_list.append([p.probabilities.get(c, 0.0) for c in LABELS])
        records.append(
            {
                "text": r["text"],
                "label": r["label"],
                "category": r.get("category") or r.get("source", "unknown"),
                "ml_pred": p.prediction,
                "ml_conf": p.confidence,
                "url_score": a.overall_risk_score,
                "msg_score": fused.message_risk_score,
                "fused_score": fused.combined_risk_score,
                "fused_level": fused.risk_level,
            }
        )

    cm = confusion_matrix(y_true, y_pred, labels=LABELS)
    prec, rec, f1, sup = precision_recall_fscore_support(
        y_true, y_pred, labels=LABELS, zero_division=0
    )

    per_class = {}
    for i, lbl in enumerate(LABELS):
        tp = int(cm[i, i])
        fn = int(sum(cm[i, :]) - tp)
        fp = int(sum(cm[:, i]) - tp)
        tn = int(cm.sum() - tp - fn - fp)
        per_class[lbl] = {
            "precision": round(float(prec[i]), 4),
            "recall": round(float(rec[i]), 4),
            "f1": round(float(f1[i]), 4),
            "fpr": round(fp / max(1, fp + tn), 4),
            "fnr": round(fn / max(1, fn + tp), 4),
            "support": int(sup[i]),
        }

    by_category = {}
    for cat in sorted({rec["category"] for rec in records}):
        sub = [rec for rec in records if rec["category"] == cat]
        by_category[cat] = {
            "count": len(sub),
            "ml_accuracy": round(
                sum(1 for rec in sub if rec["ml_pred"] == rec["label"]) / max(1, len(sub)), 4
            ),
            "fused_dangerous": sum(1 for rec in sub if rec["fused_level"] == "Dangerous"),
            "fused_suspicious": sum(1 for rec in sub if rec["fused_level"] == "Suspicious"),
            "fused_safe_or_no_strong": sum(
                1
                for rec in sub
                if rec["fused_level"] in {"No strong indicators detected", "Inspection unavailable", "Safe"}
            ),
            "misclassified_samples": [
                {
                    "text": rec["text"][:70],
                    "true": rec["label"],
                    "ml_pred": rec["ml_pred"],
                    "ml_conf": rec["ml_conf"],
                    "fused_score": rec["fused_score"],
                    "fused_level": rec["fused_level"],
                }
                for rec in sub
                if rec["ml_pred"] != rec["label"]
            ][:5],
        }

    return {
        "support": len(rows),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "log_loss": round(float(log_loss(y_true, probs_list, labels=LABELS)), 4),
        "confusion_matrix": {"labels": LABELS, "matrix": cm.tolist()},
        "per_class": per_class,
        "by_category": by_category,
    }


def main() -> None:
    report = {
        "train_url_distribution": _inspect_train_url_bias(),
        "held_out_real_test": evaluate_csv(
            BACKEND_DIR / "data" / "processed" / "messages" / "test.csv"
        ),
        "defensive_transactional_eval": evaluate_csv(
            BACKEND_DIR / "data" / "processed" / "messages" / "eval_transactional_calibration.csv"
        ),
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
