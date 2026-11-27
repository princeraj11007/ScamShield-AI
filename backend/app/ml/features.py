"""Shared text-only feature extraction for ML training and inference.

Important: URLs are never visited, fetched, or executed during feature extraction.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qs, urlsplit

import numpy as np

from app.services.url_extractor import extract_urls_from_text

_PERCENT_ENCODING_RE = re.compile(r"%[0-9a-fA-F]{2}")
_SPECIAL_CHARS_RE = re.compile(r"[^a-zA-Z0-9]")
_URL_IN_MSG_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'{}\\|^`\[\]]+", re.IGNORECASE)
_SUSPICIOUS_URL_TOKENS_RE = re.compile(
    r"(login|signin|verify|kyc|password|update|secure|account|bank|paypal|redirect|next=|\.exe|\.apk)",
    re.IGNORECASE,
)

LEXICAL_FEATURE_NAMES: tuple[str, ...] = (
    "url_length",
    "domain_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "special_char_count",
    "has_ip",
    "subdomain_count",
    "param_count",
    "encoding_count",
    "has_https",
    "has_at_symbol",
    "suspicious_token_count",
)


def extract_single_url_lexical_features(raw_url: str) -> list[float]:
    """Extract 15 deterministic lexical features from a URL string (text-only)."""
    cleaned = (raw_url or "").strip()
    candidate = cleaned if "://" in cleaned else f"http://{cleaned}"
    try:
        parsed = urlsplit(candidate)
        hostname = (parsed.hostname or "").lower()
    except ValueError:
        hostname = ""
        parsed = urlsplit("http://invalid.local")

    has_ip = 0.0
    if hostname:
        try:
            ipaddress.ip_address(hostname)
            has_ip = 1.0
        except ValueError:
            has_ip = 0.0

    labels = [lbl for lbl in hostname.split(".") if lbl]
    if labels and labels[0] == "www":
        labels = labels[1:]
    subdomain_count = float(max(0, len(labels) - 2)) if not has_ip else 0.0

    param_count = float(len(parse_qs(parsed.query, keep_blank_values=True)))
    encoding_count = float(len(_PERCENT_ENCODING_RE.findall(cleaned)))
    suspicious_tokens = float(len(_SUSPICIOUS_URL_TOKENS_RE.findall(cleaned)))

    return [
        float(len(cleaned)),
        float(len(hostname)),
        float(len(parsed.path or "")),
        float(len(parsed.query or "")),
        float(cleaned.count(".")),
        float(cleaned.count("-")),
        float(sum(ch.isdigit() for ch in cleaned)),
        float(len(_SPECIAL_CHARS_RE.findall(cleaned))),
        has_ip,
        subdomain_count,
        param_count,
        encoding_count,
        1.0 if parsed.scheme.lower() == "https" else 0.0,
        1.0 if "@" in parsed.netloc else 0.0,
        suspicious_tokens,
    ]


def extract_url_lexical_matrix(urls) -> np.ndarray:
    """Scikit-learn FunctionTransformer-compatible batch lexical feature extractor."""
    return np.asarray([extract_single_url_lexical_features(u) for u in urls], dtype=np.float64)


def preprocess_message_text(raw_text: str) -> str:
    """Normalize message text for TF-IDF while preserving scheme hints for all URLs (including bare domains)."""
    text = (raw_text or "").strip()
    extracted = extract_urls_from_text(text, source="message").detected_urls

    # Replace longest URLs first so shorter bare domains inside longer URLs are not partially replaced
    working = text
    for url in sorted(extracted, key=len, reverse=True):
        lower_u = url.lower()
        if lower_u.startswith("https://"):
            token = " __url_https__ "
        elif lower_u.startswith("http://"):
            token = " __url_http__ "
        else:
            token = " __url_other__ "
        working = re.sub(re.escape(url), token, working)

    working = working.lower()
    working = re.sub(r"\s+", " ", working).strip()
    return working


_MSG_CREDENTIAL_RE = re.compile(
    r"\b(otp|pin|cvv|kyc|pan|password|passcode|netbanking|verify|confirm\s+your\s+account)\b",
    re.IGNORECASE,
)
_MSG_URGENCY_RE = re.compile(
    r"\b(urgent|immediately|suspended|blocked|deactivated|arrest|penalty|final\s+notice|within\s+\d+\s+hours?)\b",
    re.IGNORECASE,
)
_MSG_PRIZE_RE = re.compile(
    r"\b(lottery|jackpot|prize|cash\s+reward|cash\s+grant|winner|free\s+iphone|processing\s+fee|clearance\s+fee)\b",
    re.IGNORECASE,
)
_MSG_TRANSACTIONAL_RE = re.compile(
    r"\b(order|shipped|delivered|tracking|invoice|receipt|statement|appointment|boarding\s+pass|ticket|subscription|meeting\s+notes|webinar|newsletter)\b",
    re.IGNORECASE,
)
_SHORTENER_IN_MSG_RE = re.compile(
    r"\b(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|ow\.ly|is\.gd|cutt\.ly|rb\.gy|shorturl\.at)\b",
    re.IGNORECASE,
)
_IP_URL_IN_MSG_RE = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}\b", re.IGNORECASE)


def extract_single_message_lexical_features(raw_text: str) -> list[float]:
    """Extract 10 deterministic message-level context & URL-type features."""
    text = raw_text or ""
    lower = text.lower()
    alpha_chars = [ch for ch in text if ch.isalpha()]
    upper_ratio = (
        sum(1 for ch in alpha_chars if ch.isupper()) / max(1, len(alpha_chars))
    )
    return [
        1.0 if "https://" in lower else 0.0,
        1.0 if "http://" in lower else 0.0,
        1.0 if _IP_URL_IN_MSG_RE.search(text) else 0.0,
        1.0 if _SHORTENER_IN_MSG_RE.search(text) else 0.0,
        float(len(_MSG_CREDENTIAL_RE.findall(text))),
        float(len(_MSG_URGENCY_RE.findall(text))),
        float(len(_MSG_PRIZE_RE.findall(text))),
        float(len(_MSG_TRANSACTIONAL_RE.findall(text))),
        float(text.count("!")),
        round(float(upper_ratio), 4),
    ]


def extract_message_lexical_matrix(messages) -> np.ndarray:
    """Scikit-learn FunctionTransformer-compatible batch message feature extractor."""
    return np.asarray([extract_single_message_lexical_features(m) for m in messages], dtype=np.float64)
