"""Unit tests for Message ML v4 technical corrections: metrics, bare-domain preprocessing, and dedup."""

import numpy as np
import pytest

from app.ml.features import preprocess_message_text
from ml_training.prepare_datasets_v4 import _norm_key, _template_group
from ml_training.train_message_model_v4 import compute_multiclass_metrics


def test_preprocess_message_text_bare_domains_and_exclusions() -> None:
    """Supports https, http, www, bare domains, multiple URLs, and excludes emails/words/punctuation."""
    assert preprocess_message_text("Visit https://domain.com now") == "visit __url_https__ now"
    assert preprocess_message_text("Visit http://domain.com now") == "visit __url_http__ now"
    assert preprocess_message_text("Visit www.domain.com now") == "visit __url_other__ now"
    assert preprocess_message_text("Visit domain.com/path?a=1!") == "visit __url_other__ !"
    assert (
        preprocess_message_text("Check domain.com and https://safe.org/help.")
        == "check __url_other__ and __url_https__ ."
    )
    # Must NOT extract email addresses or ordinary words/decimals
    assert preprocess_message_text("Email support@domain.com about Rs.500 and v1.2") == (
        "email support@domain.com about rs.500 and v1.2"
    )


def test_compute_multiclass_metrics_known_values_and_validation() -> None:
    """Verifies multiclass Brier score, OVR PR-AUC, class ordering, and missing-class handling."""
    y_true = ["Legitimate", "Phishing", "Spam", "Legitimate"]
    y_pred = ["Legitimate", "Phishing", "Spam", "Legitimate"]
    # Intentionally reversed model_classes order to verify column alignment
    model_classes = ["Spam", "Phishing", "Legitimate"]
    probs = np.array(
        [
            [0.05, 0.05, 0.90],
            [0.05, 0.85, 0.10],
            [0.80, 0.10, 0.10],
            [0.10, 0.10, 0.80],
        ]
    )
    res = compute_multiclass_metrics(y_true, y_pred, probs, model_classes)
    assert res["accuracy"] == 1.0
    assert res["macro_f1"] == 1.0
    assert res["pr_auc_ovr_macro"] == 1.0
    assert res["pr_auc_ovr_weighted"] == 1.0

    # Expected multiclass Brier = mean([0.05^2+0.05^2+0.1^2, 0.05^2+0.15^2+0.1^2, 0.2^2+0.1^2+0.1^2, 0.1^2+0.1^2+0.2^2])
    expected_brier = round((0.015 + 0.035 + 0.06 + 0.06) / 4.0, 4)
    assert res["brier_score_multiclass"] == expected_brier

    # Missing class ("Spam" absent in y_true) -> per_class_pr_auc["Spam"] is None, no crash
    res_missing = compute_multiclass_metrics(
        ["Legitimate", "Phishing"],
        ["Legitimate", "Phishing"],
        probs[:2],
        model_classes,
    )
    assert res_missing["per_class_pr_auc"]["Spam"] is None
    assert res_missing["pr_auc_ovr_macro"] == 1.0

    # Shape mismatch raises ValueError
    with pytest.raises(ValueError):
        compute_multiclass_metrics(y_true, y_pred, probs[:, :2], model_classes)


def test_dedup_normalization_and_template_grouping() -> None:
    """Exact and near-duplicate normalization groups templates consistently."""
    assert _norm_key("  Hello   WORLD ") == "hello world"
    g1 = _template_group("Order #1040 confirmed. Track at https://shop.example/1040")
    g2 = _template_group("Order #2099 confirmed. Track at https://other.example/2099")
    assert g1 == g2
