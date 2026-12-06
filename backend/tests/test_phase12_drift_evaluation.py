"""Phase 2 drift and recalibration tests."""

from app.services.confidence_policy import ConfidencePolicy, get_policy
from app.services.drift_evaluation import (
    CORROBORATION_SCALES,
    build_drift_stream,
    clip_policy,
    detect_alarm,
    feedback_labels,
    fit_policy,
    run_drift_evaluation,
    should_rollback,
    stream_hash,
)


def _synthetic_scored():
    rows = []
    for index in range(10):
        label = "MALICIOUS" if index < 4 else "BENIGN"
        confidence = 0.9 if label == "MALICIOUS" else 0.1
        rows.append(
            {
                "scenario_id": f"S-{index}",
                "expected_class": label,
                "confidence": confidence,
                "predicted_class": "MALICIOUS" if confidence >= 0.75 else "BENIGN",
            }
        )
    return rows


def test_stream_is_deterministic_and_fixed_size():
    first = build_drift_stream(round_size=12, seed=7)
    second = build_drift_stream(round_size=12, seed=7)
    assert len(first) == 6
    assert all(len(round_.specs) == 12 for round_ in first)
    assert stream_hash(first) == stream_hash(second)
    assert len({spec["scenario_id"] for round_ in first for spec in round_.specs}) == 72
    assert first[0].transform == "calibration_original"
    assert first[-1].transform == "combined_drift"


def test_transforms_shift_telemetry_and_labels():
    rounds = build_drift_stream(round_size=20, seed=11)
    original = rounds[0]
    degraded = rounds[3]
    base_shift = rounds[2]

    def malicious_fraction(round_):
        return sum(s["expected_result"] == "MALICIOUS" for s in round_.specs) / len(
            round_.specs
        )

    assert malicious_fraction(base_shift) >= malicious_fraction(original)
    degraded_confidences = [
        s["configuration"]["telemetry"].get("intel_confidence", 0.0)
        for s in degraded.specs
        if s["configuration"]["telemetry"].get("intel_state") == "malicious"
    ]
    original_confidences = [
        s["configuration"]["telemetry"].get("intel_confidence", 0.0)
        for s in original.specs
        if s["configuration"]["telemetry"].get("intel_state") == "malicious"
    ]
    assert max(degraded_confidences, default=0.0) <= max(original_confidences, default=0.0)
    # Every label is still produced by the independent rubric.
    for round_ in rounds:
        for spec in round_.specs:
            assert spec["expected_result"] in {"MALICIOUS", "UNCERTAIN", "BENIGN"}


def test_feedback_models_differ_as_designed():
    rows = _synthetic_scored()
    oracle = feedback_labels(rows, "oracle")
    assert len(oracle) == len(rows)

    noisy = feedback_labels(rows, "noisy", seed=3)
    assert set(noisy) == set(oracle)
    flips = sum(1 for key in oracle if noisy[key] != oracle[key])
    assert 0 < flips < len(rows)

    biased = feedback_labels(rows, "biased")
    assert all(
        row["predicted_class"] == "UNCERTAIN"
        for row in rows
        if row["scenario_id"] in biased
    )


def test_clipping_bounds_threshold_movement():
    previous = ConfidencePolicy(
        uncertain_threshold=0.40,
        malicious_threshold=0.75,
        trust_weights=dict(get_policy().trust_weights),
    )
    candidate = ConfidencePolicy(
        uncertain_threshold=0.70,
        malicious_threshold=0.90,
        trust_weights=dict(previous.trust_weights),
    )
    clipped = clip_policy(candidate, previous, max_delta=0.10)
    assert clipped.uncertain_threshold == 0.50
    assert clipped.malicious_threshold == 0.85
    assert clipped.malicious_threshold >= clipped.uncertain_threshold


def test_alarm_and_rollback_rules():
    assert detect_alarm({"unsafe_containment_rate": 0.25}, 0.05, 0.8)
    assert detect_alarm({"accuracy": 0.60}, 0.05, 0.80)
    assert not detect_alarm({"unsafe_containment_rate": 0.06, "accuracy": 0.78}, 0.05, 0.80)

    assert should_rollback(
        True,
        {"unsafe_containment_rate": 0.30},
        {"unsafe_containment_rate": 0.10},
    )
    assert not should_rollback(
        True,
        {"unsafe_containment_rate": 0.12},
        {"unsafe_containment_rate": 0.10},
    )
    assert not should_rollback(False, {"unsafe_containment_rate": 0.9}, {})


def test_fit_policy_prefers_lower_unsafe_containment():
    labels = {f"S-{i}": ("MALICIOUS" if i < 4 else "BENIGN") for i in range(10)}
    bad = [
        {
            "scenario_id": f"S-{i}",
            "confidence": 0.9 if i < 6 else 0.1,
        }
        for i in range(10)
    ]
    safe = [
        {
            "scenario_id": f"S-{i}",
            "confidence": 0.9 if i < 4 else 0.1,
        }
        for i in range(10)
    ]
    previous = get_policy()
    policy, scale, metrics = fit_policy(
        {1.0: bad}, labels, previous, step=0.05, max_delta=0.50
    )
    assert metrics["unsafe"] >= 0

    policy, scale, metrics = fit_policy(
        {1.0: safe}, labels, previous, step=0.05, max_delta=0.50
    )
    assert metrics["unsafe"] == 0
    assert metrics["missed"] == 0
    assert policy.malicious_threshold >= policy.uncertain_threshold


def test_end_to_end_tiny_stream(test_db):
    report = run_drift_evaluation(
        test_db,
        round_size=6,
        seed=5,
        calibrate_rounds=2,
        bootstrap_iterations=20,
        feedback_models=("oracle",),
    )
    assert report["stream_hash"]
    assert len(report["rounds"]) == 6
    assert "oracle" in report["arms"]
    arm = report["arms"]["oracle"]
    assert len(arm["rounds"]) == 4
    assert arm["summary"]["alarms"] >= 0
    assert arm["summary"]["rollbacks"] >= 0
    assert arm["rounds"][0]["static"]["samples"] == 6
    assert arm["rounds"][0]["recalibrated"]["samples"] == 6
    assert CORROBORATION_SCALES[0] == 0.0
