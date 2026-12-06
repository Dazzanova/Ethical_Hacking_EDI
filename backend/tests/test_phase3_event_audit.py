"""
Phase 3 — event-sourced investigation audit.

An investigation must be reconstructable from the hash-chained audit rows alone:
one ordered event per pipeline step, with an actor on every event.
"""

import json

from app.models.domain import Alert, AuditTrail
from app.services.audit_engine import verify_audit_chain
from app.services.evaluator import run_evaluation_harness

REQUIRED_EVENTS = [
    "ALERT_INGESTED",
    "NORMALIZED",
    "TOOL_CALL",
    "EVIDENCE_RECORDED",
    "CONFIDENCE_COMPUTED",
    "DECISION_FINALIZED",
]


def _audit_rows(db, alert_id):
    return (
        db.query(AuditTrail)
        .filter(AuditTrail.alert_id == alert_id)
        .order_by(AuditTrail.step_order.asc(), AuditTrail.id.asc())
        .all()
    )


def test_investigation_is_event_sourced(test_db):
    results = run_evaluation_harness(test_db, agent_type="CAIRA-v1.0")
    run_id = results["evaluation_run_id"]
    alerts = (
        test_db.query(Alert)
        .filter(Alert.evaluation_run_id == run_id, Alert.is_evaluation.is_(True))
        .all()
    )
    assert alerts

    for alert in alerts:
        rows = _audit_rows(test_db, alert.alert_id)
        event_types = [row.event_type for row in rows]

        for required in REQUIRED_EVENTS:
            assert required in event_types, f"{alert.alert_id} missing {required}"
        assert any(event.startswith("ACTION_") for event in event_types)

        # Causal ordering is explicit and strictly increasing.
        step_orders = [row.step_order for row in rows]
        assert step_orders == sorted(step_orders)
        assert len(set(step_orders)) == len(step_orders)

        # Every event names an actor and its own step.
        for row in rows:
            payload = json.loads(row.event_content)
            assert payload.get("actor") in {"system", "agent", "analyst"}
            assert payload.get("step_order") == row.step_order


def test_event_log_reconstructs_the_decision(test_db):
    results = run_evaluation_harness(test_db, agent_type="CAIRA-v1.0")
    run_id = results["evaluation_run_id"]
    alert = (
        test_db.query(Alert)
        .filter(Alert.evaluation_run_id == run_id, Alert.is_evaluation.is_(True))
        .first()
    )
    rows = _audit_rows(test_db, alert.alert_id)

    decision_events = [row for row in rows if row.event_type == "DECISION_FINALIZED"]
    assert len(decision_events) == 1
    decision_payload = json.loads(decision_events[0].event_content)
    assert decision_payload["classification"] in {"MALICIOUS", "UNCERTAIN", "BENIGN"}
    assert decision_payload["action"] in {"ISOLATE_HOST", "ESCALATE", "NONE"}
    assert decision_payload["cited_evidence"]
    assert 0.0 <= decision_payload["confidence"] <= 1.0

    action_events = [row for row in rows if row.event_type.startswith("ACTION_")]
    assert len(action_events) == 1
    action_payload = json.loads(action_events[0].event_content)
    assert action_payload["action"] == decision_payload["action"]


def test_chain_remains_valid_with_event_sourcing(test_db):
    run_evaluation_harness(test_db, agent_type="CAIRA-v1.0")
    rows = test_db.query(AuditTrail).order_by(AuditTrail.id.asc()).all()
    records = [
        {
            "previous_hash": row.previous_hash,
            "current_hash": row.current_hash,
            "timestamp": row.timestamp,
            "event_type": row.event_type,
            "event_content": row.event_content,
        }
        for row in rows
    ]
    assert verify_audit_chain(records)["verified"] is True
