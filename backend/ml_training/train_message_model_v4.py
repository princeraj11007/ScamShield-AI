"""Train, calibrate, and compare Message ML v4 candidate models against v3.0.0."""

from __future__ import annotations

import csv
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import psutil
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.svm import LinearSVC

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.ml.features import (  # noqa: E402
    extract_message_lexical_matrix,
    preprocess_message_text,
)

DATA_DIR = BACKEND_DIR / "data" / "processed" / "messages"
ARTIFACTS_DIR = BACKEND_DIR / "app" / "ml" / "artifacts"
RANDOM_SEED = 42
MODEL_VERSION = "message-ml-v4.0.0"
LABELS = ["Legitimate", "Phishing", "Spam"]


def _load_split(filename: str) -> tuple[list[str], list[str], list[str]]:
    with (DATA_DIR / filename).open("r", encoding="utf-8") as f:
        rows = [(r["text"], r["label"], r.get("source", r.get("category", "unknown"))) for r in csv.DictReader(f)]
    return [r[0] for r in rows], [r[1] for r in rows], [r[2] for r in rows]


def _build_features() -> FeatureUnion:
    return FeatureUnion(
        transformer_list=[
            (
                "word_tfidf",
                TfidfVectorizer(
                    preprocessor=preprocess_message_text,
                    ngram_range=(1, 2),
                    max_features=14000,
                    sublinear_tf=True,
                ),
            ),
            (
                "char_tfidf",
                TfidfVectorizer(
                    preprocessor=preprocess_message_text,
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    max_features=12000,
                    sublinear_tf=True,
                ),
            ),
            (
                "msg_lexical",
                Pipeline(
                    steps=[
                        ("extract", FunctionTransformer(extract_message_lexical_matrix, validate=False)),
                        ("scale", StandardScaler()),
                    ]
                ),
            ),
        ]
    )


def _evaluate_multiclass(model: Pipeline, X: list[str], y: list[str]) -> dict:
    t0 = time.perf_counter()
    preds = model.predict(X)
    probs = model.predict_proba(X)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    cm = confusion_matrix(y, preds, labels=LABELS)
    try:
        roc_ovr = round(float(roc_auc_score(y, probs, multi_class="ovr", average="weighted")), 4)
    except ValueError:
        roc_ovr = None

    return {
        "support": len(y),
        "accuracy": round(float(accuracy_score(y, preds)), 4),
        "macro_precision": round(float(precision_score(y, preds, average="macro", zero_division=0)), 4),
        "macro_recall": round(float(recall_score(y, preds, average="macro", zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y, preds, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y, preds, average="weighted", zero_division=0)), 4),
        "log_loss": round(float(log_loss(y, probs, labels=LABELS)), 4),
        "roc_auc_ovr_weighted": roc_ovr,
        "inference_latency_ms_per_sample": round(elapsed_ms / max(1, len(X)), 4),
        "confusion_matrix": {"labels": LABELS, "matrix": cm.tolist()},
        "classification_report": classification_report(y, preds, output_dict=True, zero_division=0),
    }


def main() -> None:
    proc = psutil.Process()
    proc.cpu_percent(interval=None)
    run_start = datetime.now(timezone.utc).isoformat()

    X_train, y_train, _ = _load_split("train_v4.csv")
    X_val, y_val, _ = _load_split("val_v4.csv")
    X_test, y_test, s_test = _load_split("test.csv")
    X_eval, y_eval, c_eval = _load_split("eval_transactional_calibration.csv")

    candidates = {
        "logistic_regression": Pipeline(
            steps=[
                ("features", _build_features()),
                (
                    "clf",
                    CalibratedClassifierCV(
                        LogisticRegression(
                            C=2.0,
                            max_iter=1200,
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
                            n_estimators=200,
                            max_depth=40,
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
        metrics = _evaluate_multiclass(pipe, X_val, y_val)
        metrics["training_duration_seconds"] = dur
        val_results[name] = metrics
        fitted[name] = pipe

    best_name = max(
        val_results,
        key=lambda k: (val_results[k]["macro_f1"], -val_results[k]["log_loss"]),
    )
    best_model = fitted[best_name]

    real_test_metrics = _evaluate_multiclass(best_model, X_test, y_test)
    transactional_eval_metrics = _evaluate_multiclass(best_model, X_eval, y_eval)

    # Breakdown on transactional_safe_url
    trans_safe_idx = [i for i, cat in enumerate(c_eval) if cat == "transactional_safe_url"]
    trans_safe_preds = best_model.predict([X_eval[i] for i in trans_safe_idx])
    trans_safe_acc = round(
        sum(1 for p, idx in zip(trans_safe_preds, trans_safe_idx) if p == y_eval[idx])
        / max(1, len(trans_safe_idx)),
        4,
    )

    model_path = ARTIFACTS_DIR / "message_model_v4_candidate.joblib"
    joblib.dump(best_model, model_path)

    meta = {
        "model_version": MODEL_VERSION,
        "selected_model": best_name,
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
        "held_out_real_test": real_test_metrics,
        "defensive_transactional_eval": {
            **transactional_eval_metrics,
            "transactional_safe_url_accuracy": trans_safe_acc,
        },
    }
    meta_path = ARTIFACTS_DIR / "message_model_v4_candidate_meta.json"
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
