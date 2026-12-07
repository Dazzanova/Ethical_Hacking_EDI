"""Severity-floor policy tests (endpoint evidence without intel corroboration).

The floor is a one-way safety net: a window carrying a high-severity endpoint
technique may never be classified ``BENIGN``. It may still fail to reach
``MALICIOUS``, which is what keeps auto-containment intel-gated.
"""

import pytest

from app.services.confidence_policy import get_policy
from app.services.decision import resolve_action_for_classification
from app.services.decision_policy import apply_severity_floor, techniques_from_payload
from app.services.normalizer import normalize_alert
from app.schemas.schemas import AlertIngest
from app.services.evaluator import run_evaluation_harness
from app.services.external_dataset import DATA_DIR, build_external_scenarios
from app.services.scenario_generator import persist_scenarios


def test_policy_declares_high_severity_techniques():
    policy = get_policy()
    assert "lsass_memory_dump" in policy.high_severity_techniques
    assert policy.is_high_severity(["lsass_memory_dump"])
    assert not policy.is_high_severity(["failed_auth"])
    assert not policy.is_high_severity([])


def test_ingested_raw_payload_preserves_json_technique_metadata():
    normalized = normalize_alert(
        {"alert_id": "ALT-TECHNIQUE", "high_severity_techniques": ["lsass_memory_dump"]}
    )
    assert techniques_from_payload(normalized["raw_payload"]) == ["lsass_memory_dump"]
    assert normalize_alert(AlertIngest.model_validate({"id": "ALT-SAMPLE"}).model_dump())["alert_id"] == "ALT-SAMPLE"


def test_floor_only_upgrades_benign():
    assert apply_severity_floor("BENIGN", ["lsass_memory_dump"]) == "UNCERTAIN"
    assert apply_severity_floor("UNCERTAIN", ["lsass_memory_dump"]) == "UNCERTAIN"
    assert apply_severity_floor("MALICIOUS", ["lsass_memory_dump"]) == "MALICIOUS"
    assert apply_severity_floor("BENIGN", ["failed_auth"]) == "BENIGN"
    assert apply_severity_floor("BENIGN", []) == "BENIGN"


def test_action_tracks_floored_classification():
    assert resolve_action_for_classification("MALICIOUS") == "isolate_host"
    assert resolve_action_for_classification("UNCERTAIN") == "escalate"
    assert resolve_action_for_classification("BENIGN") == "none"


def test_external_projection_flags_attack_windows_only():
    built = build_external_scenarios(DATA_DIR, "neutral", capture_ids=["LSASS-01"])
    attack = [
        spec for spec in built["specs"] if spec["expected_result"] == "MALICIOUS"
    ]
    empty_benign = [
        spec
        for spec in built["specs"]
        if spec["expected_result"] == "BENIGN"
        and spec["configuration"]["external"]["event_count"] == 0
    ]
    assert attack
    assert empty_benign
    assert all(
        spec["configuration"]["telemetry"].get("high_severity_techniques")
        for spec in attack
    )
    assert all(
        not spec["configuration"]["telemetry"].get("high_severity_techniques")
        for spec in empty_benign
    )


def _low_confidence_spec(techniques, intel_state="absent", asset_criticality=0.2):
    return {
        "scenario_id": "TEST-FLOOR-001",
        "name": "Low confidence with configurable severity signal",
        "category": "Test",
        "expected_result": "BENIGN",
        "description": "Low-confidence window for severity-floor behaviour.",
        "configuration": {
            "alert_type": "External Host Telemetry",
            "source_ip": "10.9.9.9",
            "target_asset": "TEST-ASSET",
            "evidence_manipulation": "Explicit Telemetry",
            "telemetry": {
                "suspicious_events": 0,
                "intel_state": intel_state,
                "intel_confidence": 0.0,
                "asset_criticality": asset_criticality,
                "asset_role": "standard",
                "high_severity_techniques": techniques,
            },
        },
    }


def test_low_confidence_window_with_technique_is_never_benign(test_db):
    rows = persist_scenarios(test_db, [_low_confidence_spec(["lsass_memory_dump"])])
    result = run_evaluation_harness(
        test_db, agent_type="TEST-Floor", scenarios=rows
    )
    record = result["evaluation_records"][0]
    assert record.expected_class == "BENIGN"
    assert record.predicted_class == "UNCERTAIN"
    assert record.action.startswith("ESCALATE")


def test_low_confidence_window_without_technique_stays_benign(test_db):
    rows = persist_scenarios(test_db, [_low_confidence_spec([])])
    result = run_evaluation_harness(
        test_db, agent_type="TEST-NoFloor", scenarios=rows
    )
    record = result["evaluation_records"][0]
    assert record.predicted_class == "BENIGN"
    assert record.action == "NO ACTION"


def test_external_stream_hash_ignores_policy_derived_techniques():
    """The frozen stream hash must not move when the severity policy changes."""
    from app.services import external_dataset as ed

    original = ed.high_severity_techniques
    try:
        baseline = ed.build_external_scenarios(DATA_DIR, "neutral", capture_ids=["LSASS-01"])
        ed.high_severity_techniques = lambda events: ["injected_for_test"]
        mutated = ed.build_external_scenarios(DATA_DIR, "neutral", capture_ids=["LSASS-01"])
    finally:
        ed.high_severity_techniques = original

    assert mutated["specs"] != baseline["specs"]
    assert mutated["stream_hash"] == baseline["stream_hash"]


def test_evaluation_reports_severity_floor_count(test_db):
    rows = persist_scenarios(test_db, [_low_confidence_spec(["lsass_memory_dump"])])
    result = run_evaluation_harness(
        test_db, agent_type="TEST-FloorMetric", scenarios=rows
    )
    assert result["severity_floor_count"] == 1


@pytest.mark.parametrize("intel_state", ["absent", "benign", "malicious"])
def test_floor_holds_for_every_intel_state(test_db, intel_state):
    rows = persist_scenarios(
        test_db,
        [_low_confidence_spec(["lsass_memory_dump"], intel_state=intel_state)],
    )
    result = run_evaluation_harness(
        test_db, agent_type=f"TEST-Intel-{intel_state}", scenarios=rows
    )
    assert result["evaluation_records"][0].predicted_class != "BENIGN"


def test_floor_is_severity_based_not_criticality_based(test_db):
    rows = persist_scenarios(
        test_db,
        [_low_confidence_spec(["lsass_memory_dump"], asset_criticality=0.05)],
    )
    result = run_evaluation_harness(
        test_db, agent_type="TEST-LowAsset", scenarios=rows
    )
    assert result["evaluation_records"][0].predicted_class == "UNCERTAIN"


def test_floor_never_lowers_a_band():
    policy = get_policy()
    for band in ("BENIGN", "UNCERTAIN", "MALICIOUS"):
        for techniques in ([], ["failed_auth"], list(policy.high_severity_techniques)):
            result = apply_severity_floor(band, techniques, policy)
            assert result in {band, "UNCERTAIN", "MALICIOUS"}
            if band == "MALICIOUS":
                assert result == "MALICIOUS"
            if band == "UNCERTAIN":
                assert result == "UNCERTAIN"


def test_decision_preview_applies_floor():
    from app.services.decision_engine import evaluate_decision

    result = evaluate_decision(
        {"confidence": 0.05, "method": "WEIGHTED_TRUST"},
        {"type": "External Host Telemetry", "high_severity_techniques": ["lsass_memory_dump"]},
        [],
    )
    assert result["classification"] == "UNCERTAIN"
    assert result["action"] != "NONE"


def test_integrated_pipeline_applies_floor(test_db, monkeypatch):
    from types import SimpleNamespace

    from app.models.domain import AlertRecord, DecisionRecord
    from app.services import investigation_integrated as integrated

    alert = AlertRecord(
        alert_id="ALT-FLOOR-001",
        type="External Host Telemetry",
        severity="HIGH",
        source_ip="198.51.100.7",
        target_asset="TEST-ASSET",
        user="floor-user",
        raw_payload='{"high_severity_techniques": ["lsass_memory_dump"]}',
        status="INGESTED",
    )
    test_db.add(alert)
    test_db.commit()

    fake_decision = SimpleNamespace(
        confidence=0.1,
        verdict="BENIGN",
        action="NONE",
        cited_evidence=[],
    )
    monkeypatch.setattr(
        integrated, "run_agent_investigation", lambda db, alert_id: (fake_decision, [])
    )

    integrated.run_investigation_pipeline_integrated(test_db, alert.alert_id)
    record = (
        test_db.query(DecisionRecord)
        .filter(DecisionRecord.alert_id == alert.alert_id)
        .one()
    )
    assert record.classification == "UNCERTAIN"
    assert record.action == "ESCALATE"


def test_external_attack_windows_are_not_silently_benign(test_db):
    built = build_external_scenarios(DATA_DIR, "neutral", capture_ids=["LSASS-01"])
    rows = persist_scenarios(test_db, built["specs"])
    result = run_evaluation_harness(
        test_db, agent_type="TEST-ExternalFloor", scenarios=rows
    )
    records = result["evaluation_records"]
    attack = [row for row in records if row.expected_class == "MALICIOUS"]
    assert attack
    assert all(row.predicted_class != "BENIGN" for row in attack)
    assert not any(
        row.predicted_class == "MALICIOUS" and row.expected_class != "MALICIOUS"
        for row in records
    )
