"""
Phase 5 — incident correlation and gated action policy.
"""

from datetime import datetime, timedelta, timezone

import pytest

from app.models.domain import ActionExecution, Alert, Incident
from app.services.action_policy import (
    evaluate_action,
    execute_action,
    simulate_decision_action,
)
from app.services.incidents import correlate_alert, incident_alerts, list_incidents


def _alert(db, alert_id, asset="FIN-SERVER-01", ip="10.0.0.5", user="alice", when=None):
    alert = Alert(
        alert_id=alert_id,
        type="Brute Force",
        severity="HIGH",
        source_ip=ip,
        target_asset=asset,
        user=user,
        timestamp=(when or datetime.now(timezone.utc)).isoformat(),
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def test_alerts_sharing_an_entity_form_one_incident(test_db):
    first = _alert(test_db, "ALT-INC-1")
    second = _alert(test_db, "ALT-INC-2", ip="10.0.0.99")  # same asset
    other = _alert(test_db, "ALT-INC-3", asset="HR-LAPTOP-1", ip="10.9.9.9", user="bob")

    incident = correlate_alert(test_db, first)
    same = correlate_alert(test_db, second)
    different = correlate_alert(test_db, other)

    assert same.incident_id == incident.incident_id
    assert different.incident_id != incident.incident_id
    assert sorted(incident_alerts(test_db, incident.incident_id)) == ["ALT-INC-1", "ALT-INC-2"]
    assert len(list_incidents(test_db)) == 2


def test_alerts_outside_the_window_do_not_correlate(test_db):
    old = datetime.now(timezone.utc) - timedelta(hours=3)
    first = _alert(test_db, "ALT-OLD-1", when=old)
    second = _alert(test_db, "ALT-NEW-1")

    incident_one = correlate_alert(test_db, first)
    incident_two = correlate_alert(test_db, second)

    assert incident_one.incident_id != incident_two.incident_id


def test_critical_asset_isolation_requires_approval():
    without = evaluate_action("ISOLATE_HOST", 0.9, asset_criticality=0.9)
    assert without["authorized"] is False
    assert without["approval_required"] is True

    with_approval = evaluate_action(
        "ISOLATE_HOST", 0.9, asset_criticality=0.9, approved_by="tier2@example.com"
    )
    assert with_approval["authorized"] is True
    assert with_approval["blast_radius"] == "High"


def test_low_confidence_action_is_denied(test_db):
    _alert(test_db, "ALT-ACT-1")
    result = simulate_decision_action(
        test_db,
        alert_id="ALT-ACT-1",
        action="ISOLATE_HOST",
        confidence=0.5,
        idempotency_key="sim-1",
        asset_criticality=0.3,
    )
    assert result["status"] == "DENIED"
    assert result["authorized"] is False


def test_simulation_is_idempotent(test_db):
    _alert(test_db, "ALT-ACT-2")
    first = simulate_decision_action(
        test_db,
        alert_id="ALT-ACT-2",
        action="ISOLATE_HOST",
        confidence=0.95,
        idempotency_key="sim-2",
        asset_criticality=0.3,
    )
    second = simulate_decision_action(
        test_db,
        alert_id="ALT-ACT-2",
        action="ISOLATE_HOST",
        confidence=0.95,
        idempotency_key="sim-2",
        asset_criticality=0.3,
    )

    assert first["duplicate"] is False
    assert second["duplicate"] is True
    assert first["execution_id"] == second["execution_id"]
    assert test_db.query(ActionExecution).count() == 1


def test_real_execution_is_disabled_by_default(test_db, monkeypatch):
    monkeypatch.delenv("CAIRA_ALLOW_REAL_ACTIONS", raising=False)
    _alert(test_db, "ALT-ACT-3")
    with pytest.raises(ValueError):
        execute_action(
            test_db,
            alert_id="ALT-ACT-3",
            action="ISOLATE_HOST",
            confidence=0.95,
            idempotency_key="exec-1",
        )
