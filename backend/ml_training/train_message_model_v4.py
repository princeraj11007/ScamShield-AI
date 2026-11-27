"""Train, calibrate, and compare Message ML v4 candidate models against v3.0.0."""

from __future__ import annotations

import csv
import json
import sys
import time
import warnings
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import psutil
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.exceptions import ConvergenceWarning
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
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
MODEL_VERSION = "message-ml-v4.1.0"
LABELS = ["Legitimate", "Phishing", "Spam"]


def compute_multiclass_metrics(
    y_true: list[str],
    y_pred: list[str],
    probs: np.ndarray,
    model_classes: list[str],
    labels_order: list[str] = LABELS,
) -> dict:
    """Compute multiclass metrics including OVR PR-AUC and documented multiclass Brier score.

    Multiclass Brier score definition (Brier, 1950):
        mean_i sum_k (p_{i,k} - y_{i,k})^2
    where y_{i,k} in {0, 1} is the one-hot ground-truth indicator for class k.
    Bounded in [0.0, 2.0]; lower is better.
    """
    probs_arr = np.asarray(probs, dtype=np.float64)
    if probs_arr.ndim != 2 or probs_arr.shape[0] != len(y_true) or probs_arr.shape[1] != len(model_classes):
        raise ValueError(
            f"Probability matrix shape {probs_arr.shape} does not match "
            f"({len(y_true)}, {len(model_classes)})."
        )

    # Align probability columns to labels_order
    col_indices = []
    for lbl in labels_order:
        if lbl in model_classes:
            col_indices.append(model_classes.index(lbl))
        else:
            col_indices.append(-1)

    aligned_probs = np.zeros((len(y_true), len(labels_order)), dtype=np.float64)
    for out_idx, src_idx in enumerate(col_indices):
        if src_idx >= 0:
            aligned_probs[:, out_idx] = probs_arr[:, src_idx]

    # One-hot ground truth aligned to labels_order
    label_to_idx = {lbl: idx for idx, lbl in enumerate(labels_order)}
    y_onehot = np.zeros((len(y_true), len(labels_order)), dtype=np.float64)
    for row_idx, lbl in enumerate(y_true):
        if lbl in label_to_idx:
            y_onehot[row_idx, label_to_idx[lbl]] = 1.0

    # Multiclass Brier score = mean over samples of sum_k (p_ik - y_ik)^2
    brier_multiclass = round(float(np.mean(np.sum((aligned_probs - y_onehot) ** 2, axis=1))), 4)

    # One-vs-rest PR-AUC (per-class, macro, and support-weighted)
    per_class_pr_auc: dict[str, float | None] = {}
    valid_ap: list[float] = []
    valid_weights: list[int] = []
    for idx, lbl in enumerate(labels_order):
        y_bin = y_onehot[:, idx]
        pos_count = int(y_bin.sum())
        if pos_count == 0 or pos_count == len(y_true):
            per_class_pr_auc[lbl] = None
        else:
            ap = float(average_precision_score(y_bin, aligned_probs[:, idx]))
            per_class_pr_auc[lbl] = round(ap, 4)
            valid_ap.append(ap)
            valid_weights.append(pos_count)

    pr_auc_macro = round(float(np.mean(valid_ap)), 4) if valid_ap else None
    pr_auc_weighted = (
        round(float(np.average(valid_ap, weights=valid_weights)), 4) if valid_ap else None
    )

    cm = confusion_matrix(y_true, y_pred, labels=labels_order)
    try:
        roc_ovr = round(
            float(roc_auc_score(y_true, aligned_probs, multi_class="ovr", average="weighted", labels=labels_order)),
            4,
        )
    except ValueError:
        roc_ovr = None

    return {
        "support": len(y_true),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_precision": round(float(precision_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "macro_recall": round(float(recall_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "log_loss": round(float(log_loss(y_true, aligned_probs, labels=labels_order)), 4),
        "brier_score_multiclass": brier_multiclass,
        "pr_auc_ovr_macro": pr_auc_macro,
        "pr_auc_ovr_weighted": pr_auc_weighted,
        "per_class_pr_auc": per_class_pr_auc,
        "roc_auc_ovr_weighted": roc_ovr,
        "confusion_matrix": {"labels": labels_order, "matrix": cm.tolist()},
        "classification_report": classification_report(y_true, y_pred, output_dict=True, zero_division=0),
    }


def _evaluate_multiclass(model: Pipeline, X: list[str], y: list[str]) -> dict:
    t0 = time.perf_counter()
    preds = [str(p) for p in model.predict(X)]
    probs = model.predict_proba(X)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    metrics = compute_multiclass_metrics(
        y_true=y,
        y_pred=preds,
        probs=probs,
        model_classes=[str(c) for c in model.classes_],
        labels_order=LABELS,
    )
    metrics["inference_latency_ms_per_sample"] = round(elapsed_ms / max(1, len(X)), 4)
    return metrics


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
                            max_iter=10000,
                            tol=1e-4,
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
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ConvergenceWarning)
            pipe.fit(X_train, y_train)
        conv_warnings = [w for w in caught if issubclass(w.category, ConvergenceWarning)]
        dur = round(time.perf_counter() - t0, 2)
        metrics = _evaluate_multiclass(pipe, X_val, y_val)
        metrics["training_duration_seconds"] = dur
        metrics["convergence_warnings"] = len(conv_warnings)
        metrics["converged_cleanly"] = len(conv_warnings) == 0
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
