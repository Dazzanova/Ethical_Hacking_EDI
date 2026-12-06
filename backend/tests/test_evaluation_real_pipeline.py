"""
Phase 1 — the evaluation harness must execute the real investigation pipeline.

These tests fail if the harness goes back to deriving metrics from scenario
configuration instead of persisted Alert → ToolCall → Evidence → Decision → Audit
records.
"""

import json

from app.models.domain import (
    Alert,
    AuditTrail,
    Decision,
    Evidence,
    Scenario,
    ToolCall,
)
from app.services.decision import resolve_action, resolve_verdict
from app.services.evaluator import run_evaluation_harness


def test_caira_evaluation_produces_full_provenance(test_db):
    results = run_evaluation_harness(test_db, agent_type="CAIRA-v1.0")
    run_id = results["evaluation_run_id"]
    records = results["evaluation_records"]

    assert len(records) == 8

    alerts = (
        test_db.query(Alert)
        .filter(Alert.evaluation_run_id == run_id, Alert.is_evaluation.is_(True))
        .all()
    )
    assert len(alerts) == len(records)

    for alert in alerts:
        tool_calls = (
            test_db.query(ToolCall)
            .filter(ToolCall.alert_id == alert.alert_id, ToolCall.is_evaluation.is_(True))
            .all()
        )
        evidence = (
            test_db.query(Evidence)
            .filter(Evidence.alert_id == alert.alert_id, Evidence.is_evaluation.is_(True))
            .all()
        )
        decisions = (
            test_db.query(Decision)
            .filter(Decision.alert_id == alert.alert_id, Decision.is_evaluation.is_(True))
            .all()
        )
        audits = (
            test_db.query(AuditTrail)
            .filter(AuditTrail.alert_id == alert.alert_id, AuditTrail.is_evaluation.is_(True))
            .all()
        )

        assert len(tool_calls) >= 3, f"{alert.alert_id}: missing tool calls"
        assert len(evidence) >= 3, f"{alert.alert_id}: missing evidence"
        assert len(decisions) == 1, f"{alert.alert_id}: missing decision"
        assert len(audits) >= 1, f"{alert.alert_id}: missing audit"

        decision = decisions[0]
        assert decision.classification == resolve_verdict(decision.confidence).upper()
        assert decision.action == resolve_action(decision.confidence).upper()
        # The decision must cite the evidence that produced it.
        cited = json.loads(decision.cited_evidence)
        assert cited
        assert set(cited).issubset({e.evidence_id for e in evidence})


def test_evaluation_metrics_are_derived_from_records(test_db):
    results = run_evaluation_harness(test_db, agent_type="CAIRA-v1.0")
    for record in results["evaluation_records"]:
        assert 0.0 < record.traceability <= 1.0
        assert record.audit_completeness == 1.0
        assert record.ttfc >= 0.0
        assert record.blast_radius in {"Low", "Medium", "High"}
        # Predicted class must match the stored confidence band.
        assert record.predicted_class == resolve_verdict(record.confidence).upper()


def test_custom_scenario_is_actually_evaluated(test_db):
    test_db.add(
        Scenario(
            scenario_id="SCN-CUSTOM-001",
            name="Custom Benign Scenario",
            description="Custom scenario that must be executed, not ignored.",
            category="Custom",
            expected_result="BENIGN",
            configuration=json.dumps(
                {
                    "alert_type": "Benign Login Anomaly",
                    "source_ip": "172.20.0.9",
                    "target_asset": "DEV-BOX-01",
                    "evidence_manipulation": "None",
                }
            ),
        )
    )
    test_db.commit()

    results = run_evaluation_harness(test_db, agent_type="CAIRA-v1.0")
    custom = [r for r in results["evaluation_records"] if r.scenario_id == "SCN-CUSTOM-001"]
    assert len(custom) == 1
    assert custom[0].predicted_class == "BENIGN"


def test_evaluation_alerts_stay_out_of_operational_counts(test_client, test_db):
    run_evaluation_harness(test_db, agent_type="CAIRA-v1.0")
    metrics = test_client.get("/api/metrics").json()
    assert metrics["statistics"]["total_alerts"] == 0
