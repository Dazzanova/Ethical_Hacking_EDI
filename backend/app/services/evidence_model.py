"""
Evidence model: reliability-aware confidence with corroboration and conflict.

The original confidence function was a plain weighted average, so two sources
that disagreed were averaged into a confident-looking middle value. This module
adds three things the thesis depends on:

1. **Provenance** — every evidence item can declare ``source_id``,
   ``independence_group``, ``reliability``, ``signal``, and ``observed_at``.
2. **Corroboration** — independent sources that agree on a strong signal add a
   bonus; duplicate evidence from the same independence group does not.
3. **Conflict** — strong evidence pointing in opposite directions produces a
   ``conflict_score`` and pulls confidence toward 0.5 (an explicit "we don't
   know"), instead of averaging the disagreement away.

Items without provenance keep the original weighted-average behaviour, so
existing callers and tests remain valid.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from app.services.confidence_policy import ConfidencePolicy, get_policy

MALICIOUS = "malicious"
BENIGN = "benign"
NEUTRAL = "neutral"
UNKNOWN = "unknown"

_STRONG_THRESHOLD = 0.5


@dataclass
class EvidenceAssessment:
    confidence: float
    conflict_score: float
    corroboration_bonus: float
    independent_sources: int
    dominant_signal: str
    contributions: List[Dict[str, Any]] = field(default_factory=list)
    conflicting_sources: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "confidence": self.confidence,
            "conflict_score": self.conflict_score,
            "corroboration_bonus": self.corroboration_bonus,
            "independent_sources": self.independent_sources,
            "dominant_signal": self.dominant_signal,
            "contributions": self.contributions,
            "conflicting_sources": self.conflicting_sources,
        }


def _read(item: Any, name: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(name, default)
    return getattr(item, name, default)


def _score(item: Any) -> float:
    value = _read(item, "evidence_score")
    if value is None:
        value = _read(item, "raw_strength", 0.0)
    try:
        return float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _content(item: Any) -> Dict[str, Any]:
    content = _read(item, "content", {})
    return content if isinstance(content, dict) else {}


def _infer_signal(item: Any) -> str:
    declared = _read(item, "signal")
    if declared in (MALICIOUS, BENIGN, NEUTRAL):
        return str(declared)

    content = _content(item)
    if "signal" in content and content["signal"] in (MALICIOUS, BENIGN, NEUTRAL):
        return str(content["signal"])

    if isinstance(content.get("malicious"), bool):
        return MALICIOUS if content["malicious"] else BENIGN

    suspicious = content.get("suspicious_events")
    if isinstance(suspicious, list):
        return MALICIOUS if suspicious else BENIGN

    note = str(content.get("note", "")).lower()
    if "no suspicious" in note:
        return BENIGN
    if "suspicious activity" in note:
        return MALICIOUS
    if "no record found" in note:
        return UNKNOWN

    return UNKNOWN


def _source_id(item: Any) -> str:
    source = _read(item, "source_id")
    if source:
        return str(source)
    source = _read(item, "tool_name") or _read(item, "source_tool")
    return str(source or "unknown")


def _independence_group(item: Any) -> str:
    group = _read(item, "independence_group")
    if group:
        return str(group)
    return _source_id(item)


def _reliability(item: Any) -> float:
    value = _read(item, "reliability", 1.0)
    try:
        return max(0.0, min(1.0, float(value)))
    except (TypeError, ValueError):
        return 1.0


def _trust_weight(item: Any, policy: ConfidencePolicy) -> float:
    declared = _read(item, "trust_weight")
    if declared is not None:
        try:
            if float(declared) > 0:
                return float(declared)
        except (TypeError, ValueError):
            pass
    return policy.trust_weight(str(_read(item, "trust_tier", "UNTRUSTED") or "UNTRUSTED"))


def assess_evidence(
    evidence_items: List[Any],
    policy: Optional[ConfidencePolicy] = None,
    *,
    enable_corroboration: bool = True,
    enable_conflict: bool = True,
    corroboration_scale: float = 1.0,
) -> EvidenceAssessment:
    """Compute reliability-weighted confidence with corroboration and conflict.

    ``enable_corroboration`` and ``enable_conflict`` exist solely for ablation
    experiments. Production callers use the defaults.
    """
    policy = policy or get_policy()
    if not evidence_items:
        return EvidenceAssessment(
            confidence=0.0,
            conflict_score=0.0,
            corroboration_bonus=0.0,
            independent_sources=0,
            dominant_signal=UNKNOWN,
        )

    contributions: List[Dict[str, Any]] = []
    total_weighted = 0.0
    total_weight = 0.0

    strong_malicious: Dict[str, float] = {}
    strong_benign: Dict[str, float] = {}

    for item in evidence_items:
        score = _score(item)
        weight = _trust_weight(item, policy)
        reliability = _reliability(item)
        effective_weight = weight * reliability
        signal = _infer_signal(item)
        group = _independence_group(item)
        source = _source_id(item)

        total_weighted += score * effective_weight
        total_weight += effective_weight
        contributions.append(
            {
                "source_id": source,
                "independence_group": group,
                "signal": signal,
                "evidence_score": round(score, 4),
                "reliability": round(reliability, 4),
                "trust_weight": round(weight, 4),
                "effective_weight": round(effective_weight, 4),
                "weighted_contribution": round(score * effective_weight, 4),
            }
        )

        if score >= _STRONG_THRESHOLD and reliability >= _STRONG_THRESHOLD:
            if signal == MALICIOUS:
                strong_malicious[group] = max(strong_malicious.get(group, 0.0), score)
            elif signal == BENIGN:
                strong_benign[group] = max(strong_benign.get(group, 0.0), score)

    base = total_weighted / total_weight if total_weight else 0.0

    malicious_groups = len(strong_malicious)
    benign_groups = len(strong_benign)
    independent_sources = malicious_groups + benign_groups

    corroboration_bonus = 0.0
    dominant_signal = UNKNOWN
    if enable_corroboration and malicious_groups > benign_groups and malicious_groups >= 2:
        dominant_signal = MALICIOUS
        corroboration_bonus = min(0.10, 0.05 * (malicious_groups - 1))
    elif enable_corroboration and benign_groups > malicious_groups and benign_groups >= 2:
        dominant_signal = BENIGN
        corroboration_bonus = -min(0.10, 0.05 * (benign_groups - 1))
    elif malicious_groups:
        dominant_signal = MALICIOUS
    elif benign_groups:
        dominant_signal = BENIGN

    corroboration_scale = max(0.0, float(corroboration_scale))
    corroboration_bonus = corroboration_bonus * corroboration_scale
    confidence = base + corroboration_bonus

    conflict_score = 0.0
    conflicting_sources: List[str] = []
    if enable_conflict and strong_malicious and strong_benign:
        conflict_score = min(max(strong_malicious.values()), max(strong_benign.values()))
        conflicting_sources = sorted(set(strong_malicious) | set(strong_benign))
        # Pull toward 0.5 proportionally to the strength of the contradiction.
        confidence = confidence - conflict_score * (confidence - 0.5)
        # Hard cap: a fully contradictory pair can never look confident.
        cap = 0.5 + (1.0 - conflict_score) * 0.5
        floor = 0.5 - (1.0 - conflict_score) * 0.5
        confidence = min(max(confidence, floor), cap)

    confidence = round(max(0.0, min(1.0, confidence)), 4)

    return EvidenceAssessment(
        confidence=confidence,
        conflict_score=round(conflict_score, 4),
        corroboration_bonus=round(corroboration_bonus, 4),
        independent_sources=independent_sources,
        dominant_signal=dominant_signal,
        contributions=contributions,
        conflicting_sources=conflicting_sources,
    )
