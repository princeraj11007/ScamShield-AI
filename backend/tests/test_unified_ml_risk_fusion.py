"""Comprehensive tests for unified URL + Message ML risk fusion, logging, and failure handling."""

import logging
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app
from app.ml.predictor import MLModelRegistry, MLPredictionResult
from app.services.risk_scorer import (
    compute_message_ml_contribution,
    fuse_message_and_url_risk,
)

client = TestClient(app)


def test_no_url_messages_legit_phishing_spam_scam_unit() -> None:
    """1-4, 13, 20. No-URL message ML classes produce calibrated, bounded scores."""
    legit = fuse_message_and_url_risk(
        url_risk_score=None,
        ml_msg_pred=MLPredictionResult(available=True, prediction="Legitimate", confidence=0.95),
    )
    assert legit.combined_risk_score == 0
    assert legit.risk_level == "No strong indicators detected"

    below_thresh = fuse_message_and_url_risk(
        url_risk_score=None,
        ml_msg_pred=MLPredictionResult(available=True, prediction="Phishing", confidence=0.60),
    )
    assert below_thresh.combined_risk_score == 0

    spam = fuse_message_and_url_risk(
        url_risk_score=None,
        ml_msg_pred=MLPredictionResult(available=True, prediction="Spam", confidence=0.88),
    )
    assert 25 <= (spam.combined_risk_score or 0) <= 35
    assert spam.risk_level == "Suspicious"

    phish = fuse_message_and_url_risk(
        url_risk_score=None,
        ml_msg_pred=MLPredictionResult(available=True, prediction="Phishing", confidence=0.98),
    )
    assert 50 <= (phish.combined_risk_score or 0) <= 65
    assert phish.risk_level == "Dangerous"

    scam = fuse_message_and_url_risk(
        url_risk_score=None,
        ml_msg_pred=MLPredictionResult(available=True, prediction="Scam", confidence=0.95),
    )
    assert 35 <= (scam.combined_risk_score or 0) <= 49
    assert scam.risk_level == "Suspicious"


def test_fusion_bounds_conflicts_and_no_double_counting() -> None:
    """8, 14, 15, 16. Scores stay in [0, 100], handle conflicts, and never double-count."""
    # Safe URL + Phishing message -> not masked as safe
    safe_url_phish_msg = fuse_message_and_url_risk(
        url_risk_score=0,
        ml_msg_pred=MLPredictionResult(available=True, prediction="Phishing", confidence=0.96),
    )
    assert safe_url_phish_msg.combined_risk_score >= 35
    assert safe_url_phish_msg.risk_level in {"Suspicious", "Dangerous"}

    # Polite message + Dangerous URL -> URL risk preserved
    legit_msg_bad_url = fuse_message_and_url_risk(
        url_risk_score=60,
        ml_msg_pred=MLPredictionResult(available=True, prediction="Legitimate", confidence=0.99),
    )
    assert legit_msg_bad_url.combined_risk_score == 60
    assert legit_msg_bad_url.risk_level == "Dangerous"

    # High URL score + High message score -> capped at 100
    capped = fuse_message_and_url_risk(
        url_risk_score=95,
        ml_msg_pred=MLPredictionResult(available=True, prediction="Phishing", confidence=0.99),
    )
    assert 0 <= (capped.combined_risk_score or 0) <= 100


def test_real_trained_models_end_to_end_url_message_and_no_url() -> None:
    """5, 6, 7, 20. Real trained v3.0.0 models execute during live API scans."""
    # Real no-URL phishing message
    no_url_phish = client.post(
        "/api/scan/message",
        json={"message": "Congratulations! You won a lottery prize. Claim your cash reward immediately!"},
    ).json()
    assert no_url_phish["status"] == "completed"
    assert no_url_phish["ml_analysis"]["available"] is True
    assert no_url_phish["ml_analysis"]["model_version"] == "message-ml-v4.1.0"
    assert no_url_phish["overall_risk_score"] >= 50
    assert no_url_phish["overall_risk_level"] == "Dangerous"

    # Real message with multiple URLs
    multi = client.post(
        "/api/scan/message",
        json={
            "message": (
                "Check https://example.com/help or verify at http://paypa1-secure-login.com/verify"
            )
        },
    ).json()
    assert len(multi["url_results"]) == 2
    assert multi["url_results"][0]["ml_analysis"]["available"] is True
    assert multi["url_results"][1]["ml_analysis"]["available"] is True
    assert multi["overall_risk_score"] >= 50
    assert multi["overall_risk_level"] == "Dangerous"


def test_both_models_unavailable_never_marks_no_url_safe(monkeypatch) -> None:
    """9, 10, 11. Unavailable ML models degrade safely without marking unknown text Safe."""
    monkeypatch.setattr(
        "app.api.routes.predict_message_ml",
        lambda _m: MLPredictionResult(available=False, prediction="Model unavailable", error="down"),
    )
    monkeypatch.setattr(
        "app.services.message_analyzer.predict_url_ml",
        lambda _u: MLPredictionResult(available=False, prediction="Model unavailable", error="down"),
    )
    no_url = client.post(
        "/api/scan/message",
        json={"message": "Please review this plain text notice."},
    ).json()
    assert no_url["overall_risk_score"] is None
    assert no_url["overall_risk_level"] == "Unavailable"

    with_url = client.post(
        "/api/scan/message",
        json={"message": "Visit http://paypa1-secure-login.com/verify"},
    ).json()
    assert with_url["overall_risk_score"] >= 45
    assert with_url["ml_analysis"]["available"] is False


def test_ml_logging_load_failure_and_inference_exception(tmp_path: Path, caplog) -> None:
    """17, 18. MLModelRegistry logs load/missing/inference events without leaking user text."""
    corrupt_file = tmp_path / "url_model.joblib"
    corrupt_file.write_bytes(b"corrupted-not-a-joblib")

    reg = MLModelRegistry(artifacts_dir=tmp_path)
    with caplog.at_level(logging.INFO):
        res_corrupt = reg.predict("url", "https://secret.example.com/?token=abc123")
        res_missing = reg.predict("message", "My secret OTP is 998877")

    assert res_corrupt.available is False
    assert res_missing.available is False
    assert "ML model loading failed" in caplog.text
    assert "ML model missing" in caplog.text
    assert "token=abc123" not in caplog.text
    assert "998877" not in caplog.text

    # Inference exception test
    class _BrokenModel:
        def predict(self, _x):
            raise RuntimeError("boom")

    reg._cache["url"] = (_BrokenModel(), {"model_version": "test-broken"})
    with caplog.at_level(logging.WARNING):
        res_exc = reg.predict("url", "https://example.com/?secret=xyz")
    assert res_exc.available is False
    assert "ML inference failed" in caplog.text
    assert "secret=xyz" not in caplog.text


def test_v4_transactional_safe_url_not_flagged_as_phishing() -> None:
    """V4 Message ML classifies benign transactional messages with safe URLs as Legitimate."""
    for msg in (
        "Your Amazon package has been shipped. Track delivery at https://example.com/track/9921",
        "Payment of Rs. 1,250 received for Invoice #INV-204. View receipt: https://example.com/receipts/204",
        "Your monthly bank statement is ready. Sign in via our portal https://example.com/statements",
    ):
        res = client.post("/api/scan/message", json={"message": msg}).json()
        assert res["ml_analysis"]["model_version"] == "message-ml-v4.1.0"
        assert res["ml_analysis"]["prediction"] == "Legitimate"
        assert res["overall_risk_score"] == 0
