"""
Phase 4 — analyst feedback and adaptive recalibration.

Escalated decisions enter a Tier-2 queue, an analyst verdict is stored as a
label, and recalibration proposes (optionally installs) thresholds that agree
better with those labels.
"""

import pytest

from app.models.domain import Alert, AnalystFeedback, Decision
from app.services.confidence_policy import clear_policy_override
from app.services.decision import resolve_verdict
from app.services.feedback import (
    claim_alert,
    list_feedback,
    recalibrate,
    resolve_alert,
    tier2_queue,
)


@pytest.fixture(autouse=True)
def reset_policy_override():
    clear_policy_override()
    yield
    clear_policy_override()


def _make_decision(db, suffix, confidence, classification="UNCERTAIN"):
    alert = Alert(
        alert_id=f"ALT-FB-{suffix}",
        type="Suspicious Login",
        severity="HIGH",
        source_ip="10.0.0.1",
        target_asset="ASSET-1",
        user="alice",
        status="ESCALATED",
    )
    db.add(alert)
    db.flush()
    decision = Decision(
        alert_id=alert.alert_id,
        confidence=confidence,
        classification=classification,
        action="ESCALATE",
        decision_reason="test",
        cited_evidence="[]",
    )
    db.add(decision)
    db.commit()
    return alert, decision


def test_tier2_queue_contains_unresolved_escalations(test_db):
    _make_decision(test_db, "1", 0.55)
    _make_decision(test_db, "2", 0.60)

    queue = tier2_queue(test_db)
    assert {item["alert_id"] for item in queue} == {"ALT-FB-1", "ALT-FB-2"}


def test_claim_and_resolve_remove_item_from_queue(test_db):
    alert, _ = _make_decision(test_db, "3", 0.58)

    claimed = claim_alert(test_db, alert.alert_id, "analyst@example.com")
    assert claimed.status == "CLAIMED"
    assert tier2_queue(test_db)

    resolved = resolve_alert(
        test_db,
        alert.alert_id,
        "analyst@example.com",
        "malicious",
        "Confirmed credential stuffing from a known bad ASN.",
    )
    assert resolved.status == "RESOLVED"
    assert resolved.verdict == "MALICIOUS"
    assert tier2_queue(test_db) == []
    assert len(list_feedback(test_db)) == 1


def test_resolution_requires_a_rationale(test_db):
    alert, _ = _make_decision(test_db, "4", 0.58)
    with pytest.raises(ValueError):
        resolve_alert(test_db, alert.alert_id, "analyst", "MALICIOUS", "   ")


def test_recalibration_improves_agreement_and_applies(test_db):
    samples = [
        ("5", 0.70, "MALICIOUS"),
        ("6", 0.72, "MALICIOUS"),
        ("7", 0.68, "MALICIOUS"),
        ("8", 0.55, "BENIGN"),
        ("9", 0.52, "BENIGN"),
        ("10", 0.90, "MALICIOUS"),
        ("11", 0.20, "BENIGN"),
    ]
    for suffix, confidence, verdict in samples:
        alert, _ = _make_decision(test_db, suffix, confidence)
        resolve_alert(test_db, alert.alert_id, "analyst", verdict, "reviewed")

    result = recalibrate(test_db, apply=True)

    assert result["samples"] == len(samples)
    assert result["after"]["accuracy"] >= result["before"]["accuracy"]
    assert result["improvement"] > 0
    assert result["applied"] is True
    # The process now uses the recalibrated thresholds.
    assert resolve_verdict(0.70) == "malicious"


def test_recalibration_without_feedback_is_a_noop(test_db):
    result = recalibrate(test_db)
    assert result["samples"] == 0
    assert result["applied"] is False
    assert result["improvement"] == 0.0
