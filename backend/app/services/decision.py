"""
Action and verdict resolution based on the centralized confidence policy.

The thresholds themselves live in ``confidence_policy`` so the decision engine,
agent prompt, evaluator, and API all agree.
"""

from typing import Optional

from app.services.decision_policy import classify_confidence
from app.services.confidence_policy import ConfidencePolicy, get_policy


def resolve_action(
    confidence: float, policy: Optional[ConfidencePolicy] = None
) -> str:
    """
    Resolves the automated action from the active confidence policy:
    malicious band → isolate_host
    uncertain band → escalate
    benign band    → none
    """
    classification = classify_confidence(confidence, policy)
    if classification == "MALICIOUS":
        return "isolate_host"
    elif classification == "UNCERTAIN":
        return "escalate"
    else:
        return "none"


def resolve_verdict(
    confidence: float, policy: Optional[ConfidencePolicy] = None
) -> str:
    """Resolve the verdict classification (lowercase) from the given policy."""
    return classify_confidence(confidence, policy).lower()


def resolve_action_for_classification(classification: str) -> str:
    """Map an already-computed classification to a short action code.

    Used after a policy adjustment (such as the severity floor) so the action
    always follows the final classification rather than the raw confidence.
    """
    return {
        "MALICIOUS": "isolate_host",
        "UNCERTAIN": "escalate",
        "BENIGN": "none",
    }.get(str(classification).upper(), "none")


def thresholds() -> dict:
    """Expose the active thresholds for prompts, UI, and diagnostics."""
    policy = get_policy()
    return {
        "uncertain_threshold": policy.uncertain_threshold,
        "malicious_threshold": policy.malicious_threshold,
        "trust_weights": dict(policy.trust_weights),
    }
