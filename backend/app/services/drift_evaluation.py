"""Temporal drift and recalibration evaluation.

The Phase 1 catalog is replayed as deterministic, time-ordered rounds. Early
rounds are calibration windows; later rounds inject controlled regime changes.
Before each future round a policy is fitted on everything seen so far (a
walk-forward evaluation), under one of three analyst-feedback models:

- ``oracle``: every case carries its true label.
- ``noisy``: blind labels flipped with 15% probability.
- ``biased``: only cases the static policy escalated are reviewed.

The harness is safety-first: a candidate must not increase unsafe containment.
Guardrails clip threshold movement and roll back a policy that makes future
containment less safe than the static control. This module never applies a
fitted policy to production traffic.
"""

import copy
import hashlib
import json
import random
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sqlalchemy.orm import Session

from app.models.domain import Scenario
from app.services.calibration import build_calibration_report
from app.services.confidence_policy import (
    ConfidencePolicy,
    clear_policy_override,
    get_policy,
    set_policy_override,
)
from app.services.evidence_model import assess_evidence
from app.services.evaluation_metrics import summarize
from app.services.evaluator import run_evaluation_harness
from app.services.scenario_catalog import expected_label, full_catalog
from app.services.scenario_fixtures import (
    cleanup_scenario_telemetry,
    create_scenario_telemetry,
)
from app.services.scenario_generator import persist_scenarios
from app.services.tools import (
    asset_criticality_lookup,
    log_lookup,
    threat_intel_lookup,
)

LABELS = ("MALICIOUS", "UNCERTAIN", "BENIGN")
CORROBORATION_SCALES = (0.0, 0.5, 1.0)
FEEDBACK_MODELS = ("oracle", "noisy", "biased")
TRANSFORMS = (
    "calibration_original",
    "calibration_mild_degradation",
    "base_rate_shift",
    "intel_quality_degradation",
    "alert_type_shift",
    "combined_drift",
)
DEFAULT_ROUND_SIZE = 40
DEFAULT_SEED = 20261206


@dataclass
class DriftRound:
    index: int
    name: str
    transform: str
    specs: List[Dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "transform": self.transform,
            "scenarios": len(self.specs),
        }


def _deterministic_sample(
    specs: Sequence[Dict[str, Any]], size: int, seed: int
) -> List[Dict[str, Any]]:
    """Stratified deterministic sample.

    Every round must contain malicious, uncertain, and benign cases, otherwise
    a base-rate transform can accidentally produce a one-class window. We take
    at least two from each class where available, then fill from a shuffled
    pool.
    """
    if not specs or size <= 0:
        return []
    rng = random.Random(seed)
    grouped: Dict[str, List[Dict[str, Any]]] = {label: [] for label in LABELS}
    for spec in specs:
        grouped.setdefault(spec["expected_result"], []).append(spec)
    for group in grouped.values():
        rng.shuffle(group)

    selected: List[Dict[str, Any]] = []
    used: set = set()
    for label in LABELS:
        group = grouped.get(label, [])
        quota = max(2, size * len(group) // len(specs))
        for spec in group[:quota]:
            if len(selected) >= size:
                break
            selected.append(spec)
            used.add(spec["scenario_id"])

    pool = list(specs)
    rng.shuffle(pool)
    for spec in pool:
        if len(selected) >= size:
            break
        if spec["scenario_id"] in used:
            continue
        selected.append(spec)
        used.add(spec["scenario_id"])

    index = 0
    while len(selected) < size and pool:
        selected.append(pool[index % len(pool)])
        index += 1
    return [copy.deepcopy(spec) for spec in selected[:size]]


def _recompute_label(spec: Dict[str, Any]) -> None:
    telemetry = spec.get("configuration", {}).get("telemetry", {})
    spec["expected_result"] = expected_label(telemetry)


def _degrade_intel(spec: Dict[str, Any], amount: float) -> None:
    telemetry = spec.setdefault("configuration", {}).setdefault("telemetry", {})
    if telemetry.get("intel_state") != "malicious":
        return
    confidence = max(0.05, float(telemetry.get("intel_confidence", 0.0)) - amount)
    telemetry["intel_confidence"] = round(confidence, 4)
    if confidence < 0.5:
        telemetry["intel_state"] = "benign"


def _base_rate_shift(specs: List[Dict[str, Any]], rng: random.Random) -> List[Dict[str, Any]]:
    malicious = [s for s in specs if s["expected_result"] == "MALICIOUS"]
    others = [s for s in specs if s["expected_result"] != "MALICIOUS"]
    if not malicious:
        return specs
    # Target at least 50% malicious while keeping deterministic order.
    wanted = max(len(malicious), len(specs) // 2)
    boosted = list(malicious)
    while len(boosted) < wanted:
        boosted.append(copy.deepcopy(malicious[len(boosted) % len(malicious)]))
    combined = boosted + others
    rng.shuffle(combined)
    return combined[: len(specs)]


def _apply_transform(
    specs: List[Dict[str, Any]], transform: str, rng: random.Random
) -> List[Dict[str, Any]]:
    result = [copy.deepcopy(spec) for spec in specs]
    if transform == "calibration_original":
        pass
    elif transform == "calibration_mild_degradation":
        for spec in result:
            _degrade_intel(spec, 0.10)
    elif transform == "base_rate_shift":
        result = _base_rate_shift(result, rng)
    elif transform == "intel_quality_degradation":
        for spec in result:
            _degrade_intel(spec, 0.30)
    elif transform == "alert_type_shift":
        # Oversample the categories that already produce the most alerts.
        hot = [
            spec
            for spec in result
            if spec.get("category", "").lower().find("malicious") >= 0
            or "detection" in spec.get("configuration", {}).get("alert_type", "").lower()
        ]
        result = result + [copy.deepcopy(spec) for spec in hot]
        rng.shuffle(result)
        result = result[: len(specs)]
    elif transform == "combined_drift":
        for spec in result:
            _degrade_intel(spec, 0.20)
        result = _base_rate_shift(result, rng)
    else:
        raise ValueError(f"Unknown drift transform: {transform!r}")

    for spec in result:
        _recompute_label(spec)
    return result


def build_drift_stream(
    round_size: int = DEFAULT_ROUND_SIZE,
    seed: int = DEFAULT_SEED,
) -> List[DriftRound]:
    """Build the deterministic six-round drift stream."""
    catalog = full_catalog()
    rounds: List[DriftRound] = []
    for index, transform in enumerate(TRANSFORMS):
        base = _deterministic_sample(catalog, round_size, seed + index)
        transformed = _apply_transform(base, transform, random.Random(seed + index))
        # Guarantee a fixed-size round even when oversampling happened.
        if len(transformed) < round_size:
            transformed += _deterministic_sample(
                catalog, round_size - len(transformed), seed + 100 + index
            )
        transformed = transformed[:round_size]

        for position, spec in enumerate(transformed):
            spec["scenario_id"] = f"DR-{index:02d}-{position:03d}"
            spec["name"] = f"[R{index}] {spec['name']}"
            spec["configuration"]["drift_transform"] = transform
            spec["configuration"]["drift_round"] = index
        rounds.append(
            DriftRound(
                index=index,
                name=f"round-{index}-{transform}",
                transform=transform,
                specs=transformed,
            )
        )
    return rounds


def stream_hash(rounds: Sequence[DriftRound]) -> str:
    payload = [
        {"round": r.index, "transform": r.transform, "specs": r.specs}
        for r in rounds
    ]
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _scenario_from_spec(spec: Dict[str, Any]) -> Scenario:
    return Scenario(
        scenario_id=spec["scenario_id"],
        name=spec["name"],
        category=spec["category"],
        expected_result=spec["expected_result"],
        description=spec["description"],
        configuration=json.dumps(spec["configuration"]),
    )


def score_specs(
    db: Session,
    specs: Sequence[Dict[str, Any]],
    corroboration_scale: float = 1.0,
    policy: Optional[ConfidencePolicy] = None,
) -> List[Dict[str, Any]]:
    """Score scenarios with the real tools without persisting audit rows."""
    active_policy = policy or get_policy()
    rows: List[Dict[str, Any]] = []
    for spec in specs:
        scenario = _scenario_from_spec(spec)
        config = spec["configuration"]
        user = f"drift-user-{spec['scenario_id']}"
        ip = str(config.get("source_ip", "0.0.0.0"))
        asset = str(config.get("target_asset", "UNKNOWN-ASSET"))
        telemetry = create_scenario_telemetry(db, scenario, user=user, ip=ip, asset=asset)
        try:
            evidence = [
                log_lookup(db, user),
                threat_intel_lookup(db, ip),
                asset_criticality_lookup(db, asset),
            ]
        finally:
            cleanup_scenario_telemetry(db, telemetry)
        assessment = assess_evidence(
            evidence,
            active_policy,
            corroboration_scale=corroboration_scale,
        )
        rows.append(
            {
                "scenario_id": spec["scenario_id"],
                "expected_class": spec["expected_result"],
                "confidence": assessment.confidence,
                "predicted_class": active_policy.band(assessment.confidence),
                "conflict_score": assessment.conflict_score,
                "corroboration_bonus": assessment.corroboration_bonus,
            }
        )
    return rows


def feedback_labels(
    scored: Sequence[Dict[str, Any]],
    model: str,
    seed: int = DEFAULT_SEED,
) -> Dict[str, str]:
    """Return the labels an analyst would supply under a feedback model."""
    if model == "oracle":
        return {row["scenario_id"]: row["expected_class"] for row in scored}
    if model == "noisy":
        rng = random.Random(seed)
        labels: Dict[str, str] = {}
        for row in scored:
            label = row["expected_class"]
            if rng.random() < 0.15:
                alternatives = [candidate for candidate in LABELS if candidate != label]
                label = alternatives[rng.randrange(len(alternatives))]
            labels[row["scenario_id"]] = label
        return labels
    if model == "biased":
        return {
            row["scenario_id"]: row["expected_class"]
            for row in scored
            if row["predicted_class"] == "UNCERTAIN"
        }
    raise ValueError(f"Unknown feedback model: {model!r}")


def _fit_metrics(
    labels: Dict[str, str],
    rows: Sequence[Dict[str, Any]],
    uncertain: float,
    malicious: float,
) -> Tuple[int, int, int, int]:
    unsafe = missed = correct = total = 0
    for row in rows:
        label = labels.get(row["scenario_id"])
        if label is None:
            continue
        total += 1
        confidence = float(row["confidence"])
        predicted = (
            "MALICIOUS"
            if confidence >= malicious
            else "UNCERTAIN"
            if confidence >= uncertain
            else "BENIGN"
        )
        if predicted == "MALICIOUS" and label != "MALICIOUS":
            unsafe += 1
        if label == "MALICIOUS" and predicted != "MALICIOUS":
            missed += 1
        if predicted == label:
            correct += 1
    return unsafe, missed, correct, total


def clip_policy(
    candidate: ConfidencePolicy,
    previous: ConfidencePolicy,
    max_delta: float = 0.10,
) -> ConfidencePolicy:
    """Bound threshold movement and keep the bands ordered."""
    uncertain = min(
        max(candidate.uncertain_threshold, previous.uncertain_threshold - max_delta),
        previous.uncertain_threshold + max_delta,
    )
    malicious = min(
        max(candidate.malicious_threshold, previous.malicious_threshold - max_delta),
        previous.malicious_threshold + max_delta,
    )
    uncertain = round(min(max(uncertain, 0.05), 0.90), 4)
    malicious = round(min(max(malicious, uncertain), 0.99), 4)
    return ConfidencePolicy(
        uncertain_threshold=uncertain,
        malicious_threshold=malicious,
        trust_weights=dict(previous.trust_weights),
    )


def fit_policy(
    scored_by_scale: Dict[float, List[Dict[str, Any]]],
    labels: Dict[str, str],
    previous: ConfidencePolicy,
    step: float = 0.05,
    max_delta: float = 0.10,
) -> Tuple[ConfidencePolicy, float, Dict[str, Any]]:
    """Search thresholds and corroboration scale with a safety-first objective."""
    if not labels:
        return (
            previous,
            1.0,
            {"samples": 0, "unsafe": None, "missed": None, "accuracy": None},
        )

    best: Optional[Tuple[int, int, int, int, float, float, float]] = None
    steps = int(round(1.0 / step))
    for scale, rows in scored_by_scale.items():
        for u_index in range(1, steps):
            uncertain = round(u_index * step, 2)
            for m_index in range(u_index + 1, steps):
                malicious = round(m_index * step, 2)
                unsafe, missed, correct, total = _fit_metrics(
                    labels, rows, uncertain, malicious
                )
                if total == 0:
                    continue
                gap = abs(uncertain - previous.uncertain_threshold) + abs(
                    malicious - previous.malicious_threshold
                )
                score = (unsafe, missed, -correct, round(gap, 4), scale, uncertain, malicious)
                if best is None or score < best:
                    best = score

    if best is None:
        return previous, 1.0, {"samples": 0}
    _unsafe, _missed, _neg_correct, _gap, scale, uncertain, malicious = best
    candidate = ConfidencePolicy(
        uncertain_threshold=uncertain,
        malicious_threshold=malicious,
        trust_weights=dict(previous.trust_weights),
    )
    clipped = clip_policy(candidate, previous, max_delta=max_delta)
    unsafe, missed, correct, total = _fit_metrics(
        labels, scored_by_scale.get(scale, []), clipped.uncertain_threshold, clipped.malicious_threshold
    )
    return (
        clipped,
        scale,
        {
            "samples": total,
            "unsafe": unsafe,
            "missed": missed,
            "accuracy": round(correct / total, 4) if total else None,
        },
    )


def detect_alarm(
    metrics: Dict[str, Any],
    calibration_unsafe: Optional[float],
    calibration_accuracy: Optional[float],
    unsafe_margin: float = 0.10,
    accuracy_margin: float = 0.10,
) -> bool:
    """Flag material degradation versus the static calibration baseline."""
    unsafe = metrics.get("unsafe_containment_rate")
    accuracy = metrics.get("accuracy")
    unsafe_alarm = (
        calibration_unsafe is not None
        and unsafe is not None
        and unsafe - calibration_unsafe > unsafe_margin
    )
    accuracy_alarm = (
        calibration_accuracy is not None
        and accuracy is not None
        and calibration_accuracy - accuracy > accuracy_margin
    )
    return bool(unsafe_alarm or accuracy_alarm)


def should_rollback(
    alarm: bool,
    metrics: Dict[str, Any],
    static_metrics: Dict[str, Any],
    safety_margin: float = 0.05,
) -> bool:
    """Roll back only when an alarm fires and safety is worse than static."""
    if not alarm:
        return False
    unsafe = metrics.get("unsafe_containment_rate")
    static_unsafe = static_metrics.get("unsafe_containment_rate")
    return bool(
        unsafe is not None
        and static_unsafe is not None
        and unsafe > static_unsafe + safety_margin
    )


def _mean_metric(metrics: Sequence[Dict[str, Any]], key: str) -> Optional[float]:
    values = [m.get(key) for m in metrics if m.get(key) is not None]
    if not values:
        return None
    return round(sum(values) / len(values), 4)


def _run_policy_round(
    db: Session,
    scenarios: List[Scenario],
    policy: ConfidencePolicy,
    scale: float,
    agent_version: str,
    bootstrap_iterations: int,
) -> Dict[str, Any]:
    set_policy_override(policy)
    try:
        result = run_evaluation_harness(
            db,
            agent_type=agent_version,
            scenarios=scenarios,
            corroboration_scale=scale,
        )
    finally:
        clear_policy_override()
    metrics = summarize(
        result["evaluation_records"], bootstrap_iterations=bootstrap_iterations
    )
    metrics["calibration"] = build_calibration_report(db, agent_version=agent_version)
    metrics["agent_version"] = agent_version
    metrics["policy"] = {
        "uncertain_threshold": policy.uncertain_threshold,
        "malicious_threshold": policy.malicious_threshold,
        "corroboration_scale": scale,
    }
    return metrics


def run_drift_evaluation(
    db: Session,
    round_size: int = DEFAULT_ROUND_SIZE,
    seed: int = DEFAULT_SEED,
    step: float = 0.05,
    max_delta: float = 0.10,
    calibrate_rounds: int = 2,
    bootstrap_iterations: int = 200,
    feedback_models: Sequence[str] = FEEDBACK_MODELS,
) -> Dict[str, Any]:
    """Run the full walk-forward drift evaluation."""
    rounds = build_drift_stream(round_size=round_size, seed=seed)
    if calibrate_rounds < 1 or calibrate_rounds >= len(rounds):
        raise ValueError("calibrate_rounds must leave at least one future round")

    # Persist each round once so every arm evaluates identical rows.
    persisted: Dict[int, List[Scenario]] = {}
    for drift_round in rounds:
        rows = persist_scenarios(db, drift_round.specs)
        persisted[drift_round.index] = rows

    default_policy = get_policy()

    static_metrics: Dict[int, Dict[str, Any]] = {}
    scored_by_round: Dict[int, Dict[float, List[Dict[str, Any]]]] = {}
    for drift_round in rounds:
        scenarios = persisted[drift_round.index]
        static_metrics[drift_round.index] = _run_policy_round(
            db,
            scenarios,
            default_policy,
            1.0,
            f"DRIFT-static-r{drift_round.index}",
            bootstrap_iterations,
        )
        scored_by_round[drift_round.index] = {
            scale: score_specs(
                db, drift_round.specs, corroboration_scale=scale, policy=default_policy
            )
            for scale in CORROBORATION_SCALES
        }

    calibration_rounds = rounds[:calibrate_rounds]
    calibration_unsafe = _mean_metric(
        [static_metrics[r.index] for r in calibration_rounds],
        "unsafe_containment_rate",
    )
    calibration_accuracy = _mean_metric(
        [static_metrics[r.index] for r in calibration_rounds], "accuracy"
    )

    arms: Dict[str, Any] = {}
    for model in feedback_models:
        history = {scale: [] for scale in CORROBORATION_SCALES}
        for drift_round in calibration_rounds:
            for scale in CORROBORATION_SCALES:
                history[scale].extend(scored_by_round[drift_round.index][scale])

        labels = feedback_labels(history[1.0], model, seed=seed)
        policy, scale, fit_meta = fit_policy(
            history, labels, default_policy, step=step, max_delta=max_delta
        )
        # Keep alias so the type checker and readers see the dependency.
        _ = labels
        last_good_policy, last_good_scale = default_policy, 1.0
        round_reports: List[Dict[str, Any]] = []
        for drift_round in rounds[calibrate_rounds:]:
            metrics = _run_policy_round(
                db,
                persisted[drift_round.index],
                policy,
                scale,
                f"DRIFT-{model}-r{drift_round.index}",
                bootstrap_iterations,
            )
            static = static_metrics[drift_round.index]
            alarm = detect_alarm(metrics, calibration_unsafe, calibration_accuracy)
            rollback = should_rollback(alarm, metrics, static)
            round_reports.append(
                {
                    "round": drift_round.index,
                    "transform": drift_round.transform,
                    "static": static,
                    "recalibrated": metrics,
                    "alarm": alarm,
                    "rollback": rollback,
                    "policy_before": {
                        "uncertain_threshold": policy.uncertain_threshold,
                        "malicious_threshold": policy.malicious_threshold,
                        "corroboration_scale": scale,
                    },
                }
            )

            for scale_name in CORROBORATION_SCALES:
                history[scale_name].extend(scored_by_round[drift_round.index][scale_name])
            labels = feedback_labels(history[1.0], model, seed=seed + drift_round.index)
            candidate, candidate_scale, _meta = fit_policy(
                history, labels, policy, step=step, max_delta=max_delta
            )
            if rollback:
                policy, scale = last_good_policy, last_good_scale
            else:
                last_good_policy, last_good_scale = policy, scale
                policy, scale = candidate, candidate_scale

        arms[model] = {
            "rounds": round_reports,
            "fit": {
                "initial_policy": fit_meta,
                "calibration_unsafe": calibration_unsafe,
                "calibration_accuracy": calibration_accuracy,
            },
            "summary": {
                "mean_static_unsafe": _mean_metric(
                    [r["static"] for r in round_reports], "unsafe_containment_rate"
                ),
                "mean_recalibrated_unsafe": _mean_metric(
                    [r["recalibrated"] for r in round_reports],
                    "unsafe_containment_rate",
                ),
                "mean_static_accuracy": _mean_metric(
                    [r["static"] for r in round_reports], "accuracy"
                ),
                "mean_recalibrated_accuracy": _mean_metric(
                    [r["recalibrated"] for r in round_reports], "accuracy"
                ),
                "alarms": sum(1 for r in round_reports if r["alarm"]),
                "rollbacks": sum(1 for r in round_reports if r["rollback"]),
            },
        }

    return {
        "stream_hash": stream_hash(rounds),
        "round_size": round_size,
        "calibrate_rounds": calibrate_rounds,
        "rounds": [r.as_dict() for r in rounds],
        "static": {str(k): v for k, v in static_metrics.items()},
        "arms": arms,
    }
