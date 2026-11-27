"""Tests for secure GEMINI_API_KEY configuration, .env loading, and non-exposure."""

import json
import logging

from dotenv import dotenv_values
from fastapi.testclient import TestClient

from app.core.config import GeminiConfig, _GEMINI_API_KEY_PLACEHOLDER, _parse_gemini_api_key
from app.main import app, create_app


def test_gemini_config_treats_blank_and_placeholder_as_unavailable(monkeypatch) -> None:
    """Missing or placeholder GEMINI_API_KEY must report unavailable."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    cfg_missing = GeminiConfig()
    assert cfg_missing.api_key == ""
    assert cfg_missing.is_configured is False
    assert cfg_missing.status_summary()["configured"] is False
    assert cfg_missing.status_summary()["status"] == "unavailable"

    monkeypatch.setenv("GEMINI_API_KEY", _GEMINI_API_KEY_PLACEHOLDER)
    cfg_placeholder = GeminiConfig()
    assert cfg_placeholder.api_key == ""
    assert cfg_placeholder.is_configured is False
    assert cfg_placeholder.status_summary()["status"] == "unavailable"


def test_gemini_config_reads_valid_key_and_never_exposes_in_repr_or_status(monkeypatch) -> None:
    """Configured GEMINI_API_KEY is read cleanly and hidden from repr() and status_summary()."""
    fake_key = "AIzaSyTestSecretKeyValue12345"
    monkeypatch.setenv("GEMINI_API_KEY", f"  {fake_key}  ")

    cfg = GeminiConfig()
    assert cfg.api_key == fake_key
    assert cfg.is_configured is True

    summary = cfg.status_summary()
    assert summary["configured"] is True
    assert summary["status"] == "configured"
    assert fake_key not in json.dumps(summary)
    assert fake_key not in repr(cfg)


def test_dotenv_template_and_local_env_parse_cleanly(tmp_path) -> None:
    """Verify _parse_gemini_api_key and dotenv_values read GEMINI_API_KEY from .env."""
    env_file = tmp_path / ".env"
    env_file.write_text("GEMINI_API_KEY=AIzaSyLocalDotEnvKey999\n", encoding="utf-8")
    parsed = dotenv_values(env_file)
    assert _parse_gemini_api_key(parsed.get("GEMINI_API_KEY")) == "AIzaSyLocalDotEnvKey999"


def test_health_and_scan_endpoints_never_leak_key_and_work_without_key(
    monkeypatch, caplog
) -> None:
    """API responses and startup logs never expose GEMINI_API_KEY; endpoints work with or without key."""
    fake_key = "AIzaSyTopSecretDoNotLeak98765"
    monkeypatch.setenv("GEMINI_API_KEY", fake_key)

    from app.core.config import Settings
    from app.api import routes as routes_mod
    from app import main as main_mod

    configured_settings = Settings()
    monkeypatch.setattr(routes_mod, "settings", configured_settings)
    monkeypatch.setattr(main_mod, "settings", configured_settings)

    with caplog.at_level(logging.INFO):
        with TestClient(create_app()) as test_client:
            health_res = test_client.get("/api/health")
            assert health_res.status_code == 200
            health_json = health_res.json()
            assert health_json["gemini_configured"] is True
            assert health_json["gemini_status"] == "configured"
            assert fake_key not in health_res.text

            scan_res = test_client.post("/api/scan/url", json={"url": "https://example.com"})
            assert scan_res.status_code == 200
            assert fake_key not in scan_res.text

    assert fake_key not in caplog.text

    # Also verify app works when key is missing
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    unconfigured_settings = Settings()
    monkeypatch.setattr(routes_mod, "settings", unconfigured_settings)
    monkeypatch.setattr(main_mod, "settings", unconfigured_settings)
    with TestClient(app) as test_client:
        health_res = test_client.get("/api/health")
        assert health_res.status_code == 200
        assert health_res.json()["gemini_configured"] is False
        assert health_res.json()["gemini_status"] == "unavailable"
        assert test_client.post("/api/scan/url", json={"url": "https://example.com"}).status_code == 200
