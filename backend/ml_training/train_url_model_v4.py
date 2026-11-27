"""Train, calibrate, threshold-tune (on val only), and evaluate URL ML v4 candidates."""

from __future__ import annotations

import csv
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import psutil
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.svm import LinearSVC

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.ml.features import extract_url_lexical_matrix  # noqa: E402

DATA_DIR = BACKEND_DIR / "data" / "processed" / "urls"
ARTIFACTS_DIR = BACKEND_DIR / "app" / "ml" / "artifacts"
RANDOM_SEED = 42
MODEL_VERSION = "url-ml-v4.0.0"


def _load_split(filename: str) -> tuple[list[str], list[str], list[str]]:
    with (DATA_DIR / filename).open("r", encoding="utf-8") as f:
        rows = [(r["url"], r["label"], r.get("source", "unknown")) for r in csv.DictReader(f)]
    return [r[0] for r in rows], [r[1] for r in rows], [r[2] for r in rows]


def _build_features() -> FeatureUnion:
    return FeatureUnion(
        transformer_list=[
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    max_features=12000,
                    sublinear_tf=True,
                ),
            ),
            (
                "token_tfidf",
                TfidfVectorizer(
                    token_pattern=r"[a-zA-Z0-9]{2,}",
                    ngram_range=(1, 2),
                    max_features=6000,
                    sublinear_tf=True,
                ),
            ),
            (
                "lexical",
                Pipeline(
                    steps=[
                        ("extract", FunctionTransformer(extract_url_lexical_matrix, validate=False)),
                        ("scale", StandardScaler()),
                    ]
                ),
            ),
        ]
    )


def _evaluate_with_threshold(
    model: Pipeline, X: list[str], y: list[str], threshold: float = 0.50
) -> dict:
    t0 = time.perf_counter()
    classes = list(model.classes_)
    phish_idx = classes.index("Phishing")
    probs = model.predict_proba(X)[:, phish_idx]
    preds = ["Phishing" if p >= threshold else "Legitimate" for p in probs]
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    y_bin = [1 if lbl == "Phishing" else 0 for lbl in y]
    cm = confusion_matrix(y, preds, labels=["Legitimate", "Phishing"])
    tn, fp, fn, tp = int(cm[0][0]), int(cm[0][1]), int(cm[1][0]), int(cm[1][1])
    fpr = fp / max(1, fp + tn)
    fnr = fn / max(1, fn + tp)

    roc = round(float(roc_auc_score(y_bin, probs)), 4) if len(set(y_bin)) > 1 else None
    pr = round(float(average_precision_score(y_bin, probs)), 4) if len(set(y_bin)) > 1 else None

    return {
        "support": len(y),
        "threshold": threshold,
        "accuracy": round(float(accuracy_score(y, preds)), 4),
        "macro_f1": round(float(f1_score(y, preds, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y, preds, average="weighted", zero_division=0)), 4),
        "precision_phishing": round(float(precision_score(y, preds, pos_label="Phishing", zero_division=0)), 4),
        "recall_phishing": round(float(recall_score(y, preds, pos_label="Phishing", zero_division=0)), 4),
        "f1_phishing": round(float(f1_score(y, preds, pos_label="Phishing", zero_division=0)), 4),
        "fpr": round(float(fpr), 4),
        "fnr": round(float(fnr), 4),
        "roc_auc": roc,
        "pr_auc": pr,
        "brier_score": round(float(brier_score_loss(y_bin, probs)), 4),
        "inference_latency_ms_per_sample": round(elapsed_ms / max(1, len(X)), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "classification_report": classification_report(y, preds, output_dict=True, zero_division=0),
    }


def _tune_threshold_on_val(model: Pipeline, X_val: list[str], y_val: list[str]) -> tuple[float, list[dict]]:
    classes = list(model.classes_)
    phish_idx = classes.index("Phishing")
    probs = model.predict_proba(X_val)[:, phish_idx]
    y_arr = np.array([1 if lbl == "Phishing" else 0 for lbl in y_val])

    sweep: list[dict] = []
    best_thresh = 0.50
    best_score = -1.0
    for th in (0.35, 0.40, 0.45, 0.50, 0.55, 0.60):
        pred_arr = (probs >= th).astype(int)
        fp = int(((pred_arr == 1) & (y_arr == 0)).sum())
        tn = int(((pred_arr == 0) & (y_arr == 0)).sum())
        fpr = fp / max(1, fp + tn)
        mf1 = float(f1_score(y_arr, pred_arr, average="macro", zero_division=0))
        pf1 = float(f1_score(y_arr, pred_arr, pos_label=1, zero_division=0))
        prec = float(precision_score(y_arr, pred_arr, pos_label=1, zero_division=0))
        rec = float(recall_score(y_arr, pred_arr, pos_label=1, zero_division=0))
        sweep.append({
            "threshold": th,
            "macro_f1": round(mf1, 4),
            "phishing_f1": round(pf1, 4),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "fpr": round(fpr, 4),
        })
        if fpr <= 0.04 and mf1 > best_score:
            best_score = mf1
            best_thresh = th

    return best_thresh, sweep


def main() -> None:
    proc = psutil.Process()
    proc.cpu_percent(interval=None)
    run_start = datetime.now(timezone.utc).isoformat()

    X_train, y_train, _ = _load_split("train.csv")
    X_val, y_val, _ = _load_split("val.csv")
    X_test, y_test, _ = _load_split("test.csv")
    X_phresh, y_phresh, _ = _load_split("test_phreshphish_unseen.csv")
    X_syn, y_syn, _ = _load_split("benchmark_synthetic.csv")

    candidates = {
        "logistic_regression": Pipeline(
            steps=[
                ("features", _build_features()),
                (
                    "clf",
                    CalibratedClassifierCV(
                        LogisticRegression(
                            C=2.0,
                            max_iter=1000,
                            class_weight="balanced",
                            random_state=RANDOM_SEED,
                        ),
                        cv=3,
                        method="sigmoid",
                    ),
                ),
            ]
        ),
        "linear_svc": Pipeline(
            steps=[
                ("features", _build_features()),
                (
                    "clf",
                    CalibratedClassifierCV(
                        LinearSVC(
                            C=0.5,
                            class_weight="balanced",
                            random_state=RANDOM_SEED,
                        ),
                        cv=3,
                        method="sigmoid",
                    ),
                ),
            ]
        ),
        "random_forest": Pipeline(
            steps=[
                ("features", _build_features()),
                (
                    "clf",
                    CalibratedClassifierCV(
                        RandomForestClassifier(
                            n_estimators=80,
                            max_depth=24,
                            class_weight="balanced_subsample",
                            random_state=RANDOM_SEED,
                            n_jobs=-1,
                        ),
                        cv=3,
                        method="sigmoid",
                    ),
                ),
            ]
        ),
    }

    val_results: dict[str, dict] = {}
    fitted: dict[str, Pipeline] = {}
    for name, pipe in candidates.items():
        t0 = time.perf_counter()
        pipe.fit(X_train, y_train)
        dur = round(time.perf_counter() - t0, 2)
        metrics = _evaluate_with_threshold(pipe, X_val, y_val, threshold=0.50)
        metrics["training_duration_seconds"] = dur
        val_results[name] = metrics
        fitted[name] = pipe

    best_name = max(
        val_results,
        key=lambda k: (val_results[k]["macro_f1"], -(val_results[k]["brier_score"])),
    )
    best_model = fitted[best_name]
    chosen_thresh, thresh_sweep = _tune_threshold_on_val(best_model, X_val, y_val)

    test_metrics_050 = _evaluate_with_threshold(best_model, X_test, y_test, threshold=0.50)
    test_metrics_tuned = _evaluate_with_threshold(best_model, X_test, y_test, threshold=chosen_thresh)
    phresh_metrics_050 = _evaluate_with_threshold(best_model, X_phresh, y_phresh, threshold=0.50)
    phresh_metrics_tuned = _evaluate_with_threshold(best_model, X_phresh, y_phresh, threshold=chosen_thresh)
    syn_metrics_050 = _evaluate_with_threshold(best_model, X_syn, y_syn, threshold=0.50)

    model_path = ARTIFACTS_DIR / "url_model_v4_candidate.joblib"
    joblib.dump(best_model, model_path)

    meta = {
        "model_version": MODEL_VERSION,
        "selected_model": best_name,
        "recommended_threshold": chosen_thresh,
        "training_started_at": run_start,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "random_seed": RANDOM_SEED,
        "calibrated_probabilities": True,
        "model_size_bytes": model_path.stat().st_size,
        "resource_usage": {
            "peak_or_end_rss_mb": round(proc.memory_info().rss / (1024 * 1024), 2),
            "process_cpu_percent": round(proc.cpu_percent(interval=None), 2),
        },
        "classes": list(best_model.classes_),
        "validation_comparison": val_results,
        "validation_threshold_sweep": thresh_sweep,
        "test_unseen_domains_default_050": test_metrics_050,
        "test_unseen_domains_tuned": test_metrics_tuned,
        "phreshphish_time_unseen_default_050": phresh_metrics_050,
        "phreshphish_time_unseen_tuned": phresh_metrics_tuned,
        "synthetic_supplementary_eval": syn_metrics_050,
    }
    meta_path = ARTIFACTS_DIR / "url_model_v4_candidate_meta.json"
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
