"""Centralized risk scoring, 4-state assessment classification, and explainability engine."""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.core.config import MLConfig, RiskThresholds, settings
from app.ml.predictor import MLPredictionResult
from app.services.indicators import RuleFinding
from app.services.website_inspector import InspectionOutcome

_MESSAGE_SCAM_SIGNAL_RE = re.compile(
    r"\b("
    r"otp|pin|cvv|kyc|pan|password|passcode|netbanking|"
    r"suspended|blocked|deactivated|terminated|arrest\s+warrant|penalty|"
    r"lottery|jackpot|prize|cash\s+reward|cash\s+grant|winner|won\b|"
    r"urgent|immediately|within\s+\d+\s+hours?|act\s+now|final\s+notice|"
    r"claim\s+now|claim\s+your|processing\s+fee|shipping\s+fee|clearance\s+fee|"
    r"win\s+free|free\s+iphone|earn\s+rs\.?\s*\d+|working\s+from\s+home"
    r")\b",
    re.IGNORECASE,
)


def detect_message_scam_signals(raw_message: str | None) -> bool:
    """Return True if message text contains explicit scam/credential/urgency indicators."""
    if not raw_message:
        return False
    return bool(_MESSAGE_SCAM_SIGNAL_RE.search(raw_message))


@dataclass(frozen=True)
class RiskAssessment:
    """Aggregated risk score, 4-state classification, categorized findings, and limitations."""

    risk_score: int
    rule_score: int
    ml_score_contribution: int
    risk_level: str
    inspection_status: str
    inspection_note: str
    blocked_destinations: list[str]
    completed_checks: list[str]
    detected_rules: list[RuleFinding]
    rule_explanations: list[str]
    tracker_indicators: list[RuleFinding]
    phishing_indicators: list[RuleFinding]
    malware_indicators: list[RuleFinding]
    redirect_indicators: list[RuleFinding]
    domain_intelligence: dict
    file_download_indicators: list[RuleFinding]
    reputation_status: str
    detected_indicators: list[str]
    explanations: list[str]
    recommendations: list[str]
    limitations: list[str]


def classify_risk_score(
    score: int,
    *,
    inspection_completed: bool = True,
    thresholds: RiskThresholds = settings.risk_thresholds,
) -> str:
    """Map a 0-100 score to the 4-state assessment model.

    - 50-100: Dangerous
    - 25-49:  Suspicious
    - 0-24:   'No strong indicators detected' (when website was inspected)
              or 'Inspection unavailable' (when URL-only or inspection failed/blocked)
    """
    if score > thresholds.suspicious_max:
        return "Dangerous"
    if score > thresholds.safe_max:
        return "Suspicious"
    if inspection_completed:
        return "No strong indicators detected"
    return "Inspection unavailable"


def deduplicate_findings(findings: list[RuleFinding]) -> list[RuleFinding]:
    """Prevent double-counting by deduplicating on rule_id and dedup_group."""
    by_rule_id: dict[str, RuleFinding] = {}
    for item in findings:
        if item.rule_id not in by_rule_id:
            by_rule_id[item.rule_id] = item

    deduped: list[RuleFinding] = []
    group_winners: dict[str, RuleFinding] = {}

    for item in by_rule_id.values():
        if item.dedup_group is None:
            deduped.append(item)
            continue
        existing = group_winners.get(item.dedup_group)
        if existing is None or item.score_contribution > existing.score_contribution:
            group_winners[item.dedup_group] = item

    deduped.extend(group_winners.values())
    return deduped


def compute_ml_score_contribution(
    rule_score: int,
    ml_prediction: MLPredictionResult | None,
    ml_config: MLConfig = settings.ml_config,
) -> int:
    """Compute a bounded, non-overlapping ML score contribution.

    - Never adds points if ML is unavailable or predicts Legitimate.
    - Never adds points if rule_score is already Dangerous (>= 50).
    - If rule_score == 0 and high-confidence Phishing: +25 (Suspicious).
    - If 0 < rule_score < 50 and high-confidence Phishing: capped boost (+15 max).
    """
    if (
        ml_prediction is None
        or not ml_prediction.available
        or ml_prediction.prediction != "Phishing"
        or ml_prediction.confidence is None
        or ml_prediction.confidence < ml_config.high_confidence_threshold
    ):
        return 0

    if rule_score >= 50:
        return 0
    if rule_score == 0:
        return ml_config.standalone_ml_boost

    boost = round((ml_prediction.confidence - 0.5) * 30)
    return min(ml_config.combined_ml_boost_cap, max(0, boost))


@dataclass(frozen=True)
class FusedMessageRisk:
    """Unified message-level and URL-level risk fusion result."""

    combined_risk_score: int | None
    risk_level: str
    message_risk_score: int | None
    url_risk_score: int | None
    ml_score_contribution: int
    fusion_explanation: str


def compute_message_ml_contribution(
    ml_prediction: MLPredictionResult | None,
    ml_config: MLConfig = settings.ml_config,
) -> int | None:
    """Convert calibrated message ML prediction into a bounded 0-65 risk score.

    Returns None when the message ML model is unavailable.
    """
    if ml_prediction is None or not ml_prediction.available:
        return None

    label = ml_prediction.prediction
    conf = ml_prediction.confidence
    if conf is None or label == "Legitimate" or conf < ml_config.high_confidence_threshold:
        return 0

    if label == "Spam":
        # Map 0.75..1.00 Spam confidence into bounded Suspicious range (25..35)
        return min(35, max(25, round(25 + (conf - 0.75) * 40)))

    if label in {"Phishing", "Scam"}:
        if conf >= 0.98:
            # Extreme confidence (>= 98%) maps to 50..55 (Dangerous)
            return min(55, max(50, round(50 + (conf - 0.98) * 250)))
        if conf >= 0.85:
            # High confidence (85-97%) maps to 35..49 (Suspicious)
            return min(49, max(35, round(35 + (conf - 0.85) * 108)))
        # Moderate-high confidence (75-84%) maps to 25..34 (Suspicious)
        return min(34, max(25, round(25 + (conf - 0.75) * 90)))

    return 0


def fuse_message_and_url_risk(
    *,
    url_risk_score: int | None,
    ml_msg_pred: MLPredictionResult | None,
    message_text: str | None = None,
    any_inspection_completed: bool = False,
    thresholds: RiskThresholds = settings.risk_thresholds,
    ml_config: MLConfig = settings.ml_config,
) -> FusedMessageRisk:
    """Centralized risk fusion combining message ML and URL-level rule/ML/intel scores.

    - Preserves URL-level max score without double-counting URLs.
    - Allows message ML to score no-URL messages when available.
    - Calibrates message ML against __url__ training bias when extracted URLs scored 0.
    - Prevents a safe URL from masking a suspicious/phishing message with scam indicators.
    - Never marks an input Safe when both URLs and ML are unavailable.
    """
    msg_score = compute_message_ml_contribution(ml_msg_pred, ml_config=ml_config)
    has_scam_signals = (
        detect_message_scam_signals(message_text) if message_text is not None else None
    )

    if url_risk_score is None:
        if msg_score is None:
            return FusedMessageRisk(
                combined_risk_score=None,
                risk_level="Unavailable",
                message_risk_score=None,
                url_risk_score=None,
                ml_score_contribution=0,
                fusion_explanation=(
                    "No URL was detected and the message ML model is unavailable; "
                    "risk assessment cannot be completed."
                ),
            )

        calibrated_msg_score = msg_score
        if has_scam_signals is False and calibrated_msg_score >= 25:
            # Without explicit scam/urgency/credential signals, cap uncorroborated no-URL ML below Suspicious
            calibrated_msg_score = min(20, calibrated_msg_score)

        if calibrated_msg_score > thresholds.suspicious_max:
            level = "Dangerous"
        elif calibrated_msg_score > thresholds.safe_max:
            level = "Suspicious"
        else:
            level = "No strong indicators detected"

        conf_pct = (
            f"{round(ml_msg_pred.confidence * 100)}%"
            if ml_msg_pred and ml_msg_pred.confidence is not None
            else "N/A"
        )
        pred_name = ml_msg_pred.prediction if ml_msg_pred else "Unknown"
        return FusedMessageRisk(
            combined_risk_score=calibrated_msg_score,
            risk_level=level,
            message_risk_score=calibrated_msg_score,
            url_risk_score=None,
            ml_score_contribution=calibrated_msg_score,
            fusion_explanation=(
                f"No URL detected. Message-level ML classified text as {pred_name} "
                f"({conf_pct} confidence), yielding message risk {calibrated_msg_score}/100 ({level})."
            ),
        )

    # URLs were detected and scored (URL rules + URL ML + threat intel)
    effective_msg = msg_score or 0
    if url_risk_score == 0 and has_scam_signals is False and effective_msg >= 25:
        # Neutralize __url__ training bias on benign transactional/promotional messages with safe URLs
        effective_msg = min(15, effective_msg)

    if url_risk_score >= 50:
        # URL evidence is already Dangerous; do not double-count or inflate above URL score
        combined = min(100, max(0, url_risk_score))
        synergy = 0
    elif url_risk_score == 0:
        # Safe URL must not mask a suspicious/phishing message
        combined = min(100, max(0, effective_msg))
        synergy = 0
    else:
        # 1..49 URL risk + message ML: bounded fusion capped without double-counting
        synergy = (
            min(ml_config.combined_ml_boost_cap, round(effective_msg * 0.3))
            if effective_msg >= 25
            else 0
        )
        combined = min(100, max(url_risk_score, effective_msg) + synergy)

    level = classify_risk_score(
        combined,
        inspection_completed=any_inspection_completed,
        thresholds=thresholds,
    )
    ml_delta = max(0, combined - url_risk_score)
    reported_msg_score = effective_msg if msg_score is not None else None

    if msg_score is None:
        explanation = (
            f"URL-level analysis scored {url_risk_score}/100 ({level}). "
            "Message ML was unavailable."
        )
    elif synergy > 0:
        explanation = (
            f"Combined risk {combined}/100 ({level}) fuses URL-level evidence ({url_risk_score}/100) "
            f"and message ML ({ml_msg_pred.prediction}, {effective_msg}/100) with +{synergy} multi-layer agreement."
        )
    elif effective_msg > url_risk_score:
        explanation = (
            f"Combined risk {combined}/100 ({level}) reflects message ML "
            f"({ml_msg_pred.prediction}, {effective_msg}/100) even though extracted URLs scored {url_risk_score}/100."
        )
    else:
        explanation = (
            f"Combined risk {combined}/100 ({level}) reflects URL-level evidence ({url_risk_score}/100); "
            f"message ML predicted {ml_msg_pred.prediction}."
        )

    return FusedMessageRisk(
        combined_risk_score=combined,
        risk_level=level,
        message_risk_score=reported_msg_score,
        url_risk_score=url_risk_score,
        ml_score_contribution=ml_delta,
        fusion_explanation=explanation,
    )


def score_indicators(
    findings: list[RuleFinding],
    *,
    domain_intelligence: dict | None = None,
    inspection_outcome: InspectionOutcome | None = None,
    ml_prediction: MLPredictionResult | None = None,
    thresholds: RiskThresholds = settings.risk_thresholds,
    ml_config: MLConfig = settings.ml_config,
) -> RiskAssessment:
    """Deduplicate findings, combine rule + ML safely, and categorize results."""
    unique_findings = deduplicate_findings(findings)

    raw_rule_score = sum(
        f.score_contribution
        for f in unique_findings
        if f.detection_status == "Detected" and f.score_contribution > 0
    )
    bounded_rule_score = min(100, max(0, raw_rule_score))
    ml_boost = compute_ml_score_contribution(bounded_rule_score, ml_prediction, ml_config=ml_config)
    bounded_score = min(100, max(0, bounded_rule_score + ml_boost))

    outcome = inspection_outcome or InspectionOutcome(
        status="not_requested",
        reason="URL-only analysis — website content was not inspected.",
    )
    inspection_completed = outcome.status == "completed"
    risk_level = classify_risk_score(
        bounded_score,
        inspection_completed=inspection_completed,
        thresholds=thresholds,
    )

    if outcome.status == "completed":
        inspection_status = "Detected" if bounded_score >= 25 else "Completed"
        inspection_note = "Isolated read-only website inspection completed."
    elif outcome.status == "blocked":
        inspection_status = "Blocked for safety"
        inspection_note = outcome.reason or "Website inspection was blocked for safety."
    elif outcome.status == "unavailable":
        inspection_status = "Check unavailable"
        inspection_note = outcome.reason or "Website inspection was unavailable."
    else:
        inspection_status = "Check unavailable"
        inspection_note = "URL-only analysis — website content was not inspected."

    completed_checks = ["URL structure & obfuscation", "URL-based redirect & file rules"]
    if outcome.status == "completed":
        completed_checks.append("Isolated read-only HTML, script, form & cookie inspection")

    detected_rules = [
        f for f in unique_findings if f.detection_status == "Detected" and f.score_contribution > 0
    ]
    rule_explanations = [
        f"{f.rule_name} (+{f.score_contribution}): {f.explanation}"
        for f in detected_rules
    ]

    tracker_indicators = [f for f in unique_findings if f.category == "tracker"]
    phishing_indicators = [f for f in unique_findings if f.category == "phishing"]
    malware_indicators = [f for f in unique_findings if f.category == "malware"]
    redirect_indicators = [f for f in unique_findings if f.category == "redirect"]
    file_download_indicators = [f for f in unique_findings if f.category == "file_download"]

    domain_intel = domain_intelligence or {
        "provider_name": "unconfigured",
        "reputation_status": "Check unavailable",
        "domain_age_status": "Check unavailable",
        "domain_age_days": None,
        "confidence": None,
        "note": "No external threat-intelligence provider is configured.",
    }
    reputation_status = str(domain_intel.get("reputation_status", "Check unavailable"))
    if reputation_status != "Check unavailable":
        completed_checks.append("External threat-intelligence reputation check")

    recommendations: list[str] = []
    seen_recs: set[str] = set()
    for f in detected_rules:
        if f.recommendation not in seen_recs:
            seen_recs.add(f.recommendation)
            recommendations.append(f.recommendation)

    if not recommendations:
        recommendations.append(
            "No strong malicious indicators were detected, but safety is not verified. "
            "Always double-check the domain and sender before entering sensitive information."
        )

    limitations: list[str] = []
    if not inspection_completed:
        limitations.append(inspection_note)
    else:
        limitations.append(
            "Read-only HTML inspection does not execute JavaScript, click buttons, or submit forms."
        )
    if reputation_status == "Check unavailable":
        limitations.append(
            "External malware and domain-reputation checks were unavailable; a low score does not guarantee safety."
        )

    return RiskAssessment(
        risk_score=bounded_score,
        rule_score=bounded_rule_score,
        ml_score_contribution=ml_boost,
        risk_level=risk_level,
        inspection_status=inspection_status,
        inspection_note=inspection_note,
        blocked_destinations=list(outcome.blocked_destinations),
        completed_checks=completed_checks,
        detected_rules=detected_rules,
        rule_explanations=rule_explanations,
        tracker_indicators=tracker_indicators,
        phishing_indicators=phishing_indicators,
        malware_indicators=malware_indicators,
        redirect_indicators=redirect_indicators,
        domain_intelligence=domain_intel,
        file_download_indicators=file_download_indicators,
        reputation_status=reputation_status,
        detected_indicators=[f.rule_name for f in detected_rules],
        explanations=[f.explanation for f in detected_rules],
        recommendations=recommendations,
        limitations=limitations,
    )
