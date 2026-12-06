"""
Single source of truth for confidence policy.

Thresholds and trust weights used to live in several modules (decision engine,
prompt, evaluator, UI). They now come from here so a recalibration or an
operator override changes behaviour everywhere at once.

Overrides are read from the environment on every call, which keeps tests and
future adaptive recalibration simple:

- ``CAIRA_UNCERTAIN_THRESHOLD``  (default 0.40)
- ``CAIRA_MALICIOUS_THRESHOLD``  (default 0.75)
- ``CAIRA_TRUST_WEIGHT_VERIFIED`` / ``..._CORROBORATED`` / ``..._UNTRUSTED``
"""

import os
from dataclasses import dataclass, field
from typing import Dict, Iterable, Optional, Tuple


DEFAULT_UNCERTAIN_THRESHOLD = 0.40
DEFAULT_MALICIOUS_THRESHOLD = 0.75
DEFAULT_TRUST_WEIGHTS: Dict[str, float] = {
    "VERIFIED": 1.0,
    "CORROBORATED": 0.6,
    "UNTRUSTED": 0.2,
}

# Reviewed, versioned severity floor. A benign-band window carrying one of
# these endpoint techniques is escalated to UNCERTAIN rather than silently
# closed. This does not authorize containment; that still needs MALICIOUS
# confidence.
DEFAULT_HIGH_SEVERITY_TECHNIQUES: Tuple[str, ...] = (
    "lsass_memory_access",
    "lsass_memory_dump",
    "credential_dump",
    "mimikatz",
    "procdump",
    "comsvcs",
    "minidump",
    "sekurlsa",
    "secretsdump",
    "ntdsutil",
)

_WEIGHT_ENV = {
    "VERIFIED": "CAIRA_TRUST_WEIGHT_VERIFIED",
    "CORROBORATED": "CAIRA_TRUST_WEIGHT_CORROBORATED",
    "UNTRUSTED": "CAIRA_TRUST_WEIGHT_UNTRUSTED",
}


@dataclass(frozen=True)
class ConfidencePolicy:
    uncertain_threshold: float = DEFAULT_UNCERTAIN_THRESHOLD
    malicious_threshold: float = DEFAULT_MALICIOUS_THRESHOLD
    trust_weights: Dict[str, float] = field(default_factory=lambda: dict(DEFAULT_TRUST_WEIGHTS))
    high_severity_techniques: Tuple[str, ...] = DEFAULT_HIGH_SEVERITY_TECHNIQUES

    def band(self, confidence: float) -> str:
        if confidence >= self.malicious_threshold:
            return "MALICIOUS"
        if confidence >= self.uncertain_threshold:
            return "UNCERTAIN"
        return "BENIGN"

    def is_high_severity(self, techniques: Iterable[str]) -> bool:
        """Return True when any supplied technique is in the severity set."""
        normalized = {str(item).strip().lower() for item in (techniques or ())}
        return bool(normalized.intersection(self.high_severity_techniques))

    def trust_weight(self, tier: str) -> float:
        return self.trust_weights.get(str(tier or "").upper(), self.trust_weights["UNTRUSTED"])

    def as_dict(self) -> Dict:
        return {
            "uncertain_threshold": self.uncertain_threshold,
            "malicious_threshold": self.malicious_threshold,
            "trust_weights": dict(self.trust_weights),
            "high_severity_techniques": list(self.high_severity_techniques),
        }


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_tuple(name: str, default: Tuple[str, ...]) -> Tuple[str, ...]:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    values = tuple(item.strip().lower() for item in raw.split(",") if item.strip())
    return values or default


_active_override: Optional[ConfidencePolicy] = None


def set_policy_override(policy: ConfidencePolicy) -> None:
    """Install a recalibrated policy for the current process."""
    global _active_override
    _active_override = policy


def clear_policy_override() -> None:
    global _active_override
    _active_override = None


def get_policy() -> ConfidencePolicy:
    """Return the active confidence policy, applying overrides then environment."""
    if _active_override is not None:
        return _active_override

    uncertain = _env_float("CAIRA_UNCERTAIN_THRESHOLD", DEFAULT_UNCERTAIN_THRESHOLD)
    malicious = _env_float("CAIRA_MALICIOUS_THRESHOLD", DEFAULT_MALICIOUS_THRESHOLD)
    if malicious < uncertain:
        malicious = uncertain

    weights = {
        tier: _env_float(env_name, DEFAULT_TRUST_WEIGHTS[tier])
        for tier, env_name in _WEIGHT_ENV.items()
    }
    return ConfidencePolicy(
        uncertain_threshold=uncertain,
        malicious_threshold=malicious,
        trust_weights=weights,
        high_severity_techniques=_env_tuple(
            "CAIRA_HIGH_SEVERITY_TECHNIQUES", DEFAULT_HIGH_SEVERITY_TECHNIQUES
        ),
    )


def trust_weight(tier: str) -> float:
    return get_policy().trust_weight(tier)
