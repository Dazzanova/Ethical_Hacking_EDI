"""Ablation arms for the CAIRA evaluation harness.

An arm is a controlled change to one part of the decision pipeline. Running the
same frozen scenarios under every arm answers "which component changes the
outcome?" It does **not** answer "is CAIRA better than another product?" — that
requires external baselines, which this harness deliberately does not fake.

Arms are identified by short, stable names so reports can be compared across
runs. ``full`` is the production configuration.
"""

from dataclasses import dataclass, field
from typing import Callable, Dict, Optional

from app.services.confidence_policy import (
    ConfidencePolicy,
    get_policy,
)


@dataclass(frozen=True)
class AblationArm:
    name: str
    description: str
    policy_factory: Callable[[], ConfidencePolicy]
    enable_corroboration: bool = True
    enable_conflict: bool = True
    # ``rule_mock`` arms bypass the investigation pipeline entirely; the runner
    # handles them by name.
    kind: str = "confidence_ablation"
    metadata: Dict[str, str] = field(default_factory=dict)


def _equal_trust_policy() -> ConfidencePolicy:
    base = get_policy()
    return ConfidencePolicy(
        uncertain_threshold=base.uncertain_threshold,
        malicious_threshold=base.malicious_threshold,
        trust_weights={"VERIFIED": 1.0, "CORROBORATED": 1.0, "UNTRUSTED": 1.0},
    )


def _no_gate_policy() -> ConfidencePolicy:
    base = get_policy()
    return ConfidencePolicy(
        uncertain_threshold=base.uncertain_threshold,
        malicious_threshold=base.uncertain_threshold,
        trust_weights=dict(base.trust_weights),
    )


def _default_policy() -> ConfidencePolicy:
    return get_policy()


ABLATION_ARMS: Dict[str, AblationArm] = {
    "full": AblationArm(
        name="full",
        description="Production evidence model, trust weights, conflict and gate.",
        policy_factory=_default_policy,
    ),
    "no_trust_weighting": AblationArm(
        name="no_trust_weighting",
        description="Every provenance tier weighted equally.",
        policy_factory=_equal_trust_policy,
    ),
    "no_conflict_handling": AblationArm(
        name="no_conflict_handling",
        description="Contradictory strong evidence is averaged instead of pulled to 0.5.",
        policy_factory=_default_policy,
        enable_conflict=False,
    ),
    "no_corroboration": AblationArm(
        name="no_corroboration",
        description="Independent agreeing sources add no bonus.",
        policy_factory=_default_policy,
        enable_corroboration=False,
    ),
    "no_evidence_gate": AblationArm(
        name="no_evidence_gate",
        description="Contain at the uncertain threshold; acts on weak evidence.",
        policy_factory=_no_gate_policy,
    ),
    "rule_baseline": AblationArm(
        name="rule_baseline",
        description="Deterministic keyword strawman, not a competing product.",
        policy_factory=_default_policy,
        kind="rule_mock",
    ),
}

DEFAULT_ARM = "full"


def get_arm(name: str) -> AblationArm:
    try:
        return ABLATION_ARMS[name]
    except KeyError as exc:
        raise ValueError(
            f"Unknown ablation arm {name!r}. Valid arms: {sorted(ABLATION_ARMS)}"
        ) from exc


def arm_names(include_rule_baseline: bool = True) -> list:
    return [
        name
        for name, arm in ABLATION_ARMS.items()
        if include_rule_baseline or arm.kind != "rule_mock"
    ]
