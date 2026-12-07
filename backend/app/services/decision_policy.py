"""
CAIRA Decision Policy Module

Centralized, single source of truth for classification thresholds and actions.
Thresholds and trust weights come from ``confidence_policy``; this module turns
them into classifications, action bands, and human-readable rationale.
"""

import json
from typing import Iterable, Optional

from app.services.confidence_policy import (
    DEFAULT_MALICIOUS_THRESHOLD,
    DEFAULT_UNCERTAIN_THRESHOLD,
    ConfidencePolicy,
    get_policy,
)

# Re-exported defaults for callers and tests that referenced them.
BENIGN_MAX = round(DEFAULT_UNCERTAIN_THRESHOLD - 0.01, 2)  # confidence <= 0.39 → BENIGN
UNCERTAIN_MIN = DEFAULT_UNCERTAIN_THRESHOLD  # confidence >= 0.40 and < 0.75 → UNCERTAIN
MALICIOUS_MIN = DEFAULT_MALICIOUS_THRESHOLD  # confidence >= 0.75 → MALICIOUS


def classify_confidence(
    confidence: float, policy: Optional[ConfidencePolicy] = None
) -> str:
    """
    Deterministic confidence-to-classification mapping.

    Returns one of: MALICIOUS, UNCERTAIN, BENIGN
    """
    return (policy or get_policy()).band(confidence)


def apply_severity_floor(
    classification: str,
    techniques: Optional[Iterable[str]] = None,
    policy: Optional[ConfidencePolicy] = None,
) -> str:
    """Never allow a high-severity technique to be silently ``BENIGN``.

    The floor is one-way: it upgrades ``BENIGN`` to ``UNCERTAIN`` when a
    reviewed high-severity technique is present, and leaves every other
    classification unchanged. It never authorizes containment.
    """
    policy = policy or get_policy()
    if classification == "BENIGN" and policy.is_high_severity(techniques or ()):
        return "UNCERTAIN"
    return classification


def techniques_from_payload(raw_payload: Optional[str]) -> list:
    """Read endpoint technique labels from a stored alert payload."""
    if not raw_payload:
        return []
    try:
        payload = json.loads(raw_payload)
    except (TypeError, ValueError):
        return []
    if not isinstance(payload, dict):
        return []
    techniques = payload.get("high_severity_techniques")
    if not isinstance(techniques, list):
        return []
    return [str(item) for item in techniques]


def get_action_for_classification(classification: str, alert: dict = None) -> str:
    """
    Maps classification to authorized action.
    """
    if classification == "MALICIOUS":
        target_asset = alert.get("target_asset", "Asset") if alert else "Asset"
        source_ip = alert.get("source_ip", "0.0.0.0") if alert else "0.0.0.0"
        return f"CONTAINMENT RECOMMENDED — Host Isolation ({target_asset}) & IP Block ({source_ip}); use gated action workflow"
    elif classification == "UNCERTAIN":
        return "ESCALATE TO HUMAN ANALYST"
    else:  # BENIGN
        return "NO ACTION"


def is_containment_authorized(classification: str) -> bool:
    """
    Determines if automated containment action is authorized for this classification.

    Returns True only for MALICIOUS classification.
    """
    return classification == "MALICIOUS"


def get_decision_reason(classification: str, confidence: float, evidence_list: list) -> str:
    """
    Generates human-readable rationale for the classification decision.
    """
    policy = get_policy()
    verified_count = sum(1 for e in evidence_list if e.get("trust_tier") == "VERIFIED")
    corroborated_count = sum(1 for e in evidence_list if e.get("trust_tier") == "CORROBORATED")
    untrusted_count = sum(1 for e in evidence_list if e.get("trust_tier") == "UNTRUSTED")

    if classification == "MALICIOUS":
        return (
            f"High confidence score ({confidence:.2f} >= {policy.malicious_threshold}) supported by {verified_count} Verified "
            f"and {corroborated_count} Corroborated evidence items. Containment is recommended, "
            f"but no adapter is dispatched until an authorized operator requests a gated simulation or execution."
        )
    elif classification == "UNCERTAIN":
        return (
            f"Moderate confidence score ({confidence:.2f} in band [{policy.uncertain_threshold}, {policy.malicious_threshold}]). Evidence score is indeterminate "
            f"or contains conflicting indicators ({untrusted_count} untrusted sources). Direct containment withheld; "
            f"escalated to Tier-2 SOC Analyst for human-in-the-loop review."
        )
    else:  # BENIGN
        return (
            f"Low confidence score ({confidence:.2f} < {policy.uncertain_threshold}). Evidence indicates benign operational noise or false alarm. "
            f"No containment required. Ticket closed with monitoring logging."
        )


# ─── HELPER: Get Threshold Band ─────────────────────────────────────────

def get_threshold_band(confidence: float) -> str:
    """
    Returns human-readable threshold band for a confidence value.
    Useful for debugging and logging.
    """
    policy = get_policy()
    if confidence >= policy.malicious_threshold:
        return f"MALICIOUS (>= {policy.malicious_threshold})"
    elif confidence >= policy.uncertain_threshold:
        return f"UNCERTAIN ([{policy.uncertain_threshold}, {policy.malicious_threshold}])"
    else:
        return f"BENIGN (<= {round(policy.uncertain_threshold - 0.01, 2)})"
