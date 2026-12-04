"""
Action and verdict resolution based on the centralized confidence policy.

The thresholds themselves live in ``confidence_policy`` so the decision engine,
agent prompt, evaluator, and API all agree.
"""

from app.services.decision_policy import classify_confidence
from app.services.confidence_policy import get_policy


def resolve_action(confidence: float) -> str:
    """
    Resolves the automated action from the active confidence policy:
    malicious band → isolate_host
    uncertain band → escalate
    benign band    → none
    """
    classification = classify_confidence(confidence)
    if classification == "MALICIOUS":
        return "isolate_host"
    elif classification == "UNCERTAIN":
        return "escalate"
    else:
        return "none"


def resolve_verdict(confidence: float) -> str:
    """Resolve the verdict classification (lowercase) from the active policy."""
    return classify_confidence(confidence).lower()


def thresholds() -> dict:
    """Expose the active thresholds for prompts, UI, and diagnostics."""
    policy = get_policy()
    return {
        "uncertain_threshold": policy.uncertain_threshold,
        "malicious_threshold": policy.malicious_threshold,
        "trust_weights": dict(policy.trust_weights),
    }
