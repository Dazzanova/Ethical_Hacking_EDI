"""
Policy persistence — recalibrated thresholds survive a restart.
"""

import pytest
from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app
from app.models.domain import Alert, ConfidencePolicyVersion, Decision
from app.services.confidence_policy import (
    ConfidencePolicy,
    clear_policy_override,
    get_policy,
)
from app.services.feedback import recalibrate, resolve_alert
from app.services.policy_store import (
    activate_policy_version,
    active_policy_version,
    list_policy_versions,
    load_active_policy,
    save_policy_version,
)


@pytest.fixture(autouse=True)
def reset_policy_override():
    clear_policy_override()
    yield
    clear_policy_override()


def _decision(db, suffix, confidence, classification="UNCERTAIN"):
    alert = Alert(
        alert_id=f"ALT-POL-{suffix}",
        type="Suspicious Login",
        severity="HIGH",
        source_ip="10.0.0.1",
        target_asset="ASSET-POL",
        user="alice",
        status="ESCALATED",
    )
    db.add(alert)
    db.flush()
    db.add(
        Decision(
            alert_id=alert.alert_id,
            confidence=confidence,
            classification=classification,
            action="ESCALATE",
            decision_reason="test",
            cited_evidence="[]",
        )
    )
    db.commit()
    return alert


def test_applied_recalibration_is_persisted_and_reloaded(test_db):
    for suffix, confidence, verdict in [
        ("1", 0.70, "MALICIOUS"),
        ("2", 0.72, "MALICIOUS"),
        ("3", 0.52, "BENIGN"),
    ]:
        alert = _decision(test_db, suffix, confidence)
        resolve_alert(test_db, alert.alert_id, "analyst", verdict, "reviewed")

    result = recalibrate(test_db, apply=True, actor="tier2@example.com")
    assert result["applied"] is True

    rows = test_db.query(ConfidencePolicyVersion).all()
    assert len(rows) == 1
    assert rows[0].applied is True
    assert rows[0].created_by == "tier2@example.com"
    assert rows[0].version == result["policy_version"]

    # Simulate a restart: drop the in-process override, then reload from DB.
    clear_policy_override()
    loaded = load_active_policy(test_db)
    assert loaded is not None
    assert loaded.uncertain_threshold == result["proposed"]["uncertain_threshold"]
    assert loaded.malicious_threshold == result["proposed"]["malicious_threshold"]
    assert get_policy().as_dict() == result["proposed"]


def test_only_one_version_is_active_and_activation_switches_policy(test_db):
    first = save_policy_version(
        test_db,
        ConfidencePolicy(uncertain_threshold=0.30, malicious_threshold=0.80),
        samples=10,
        before_accuracy=0.5,
        after_accuracy=0.9,
        improvement=0.4,
        applied=True,
        actor="a",
        version="POLICY-TEST-A",
    )
    second = save_policy_version(
        test_db,
        ConfidencePolicy(uncertain_threshold=0.45, malicious_threshold=0.70),
        samples=20,
        before_accuracy=0.6,
        after_accuracy=0.95,
        improvement=0.35,
        applied=True,
        actor="b",
        version="POLICY-TEST-B",
    )

    test_db.refresh(first)
    assert first.applied is False  # deactivated by the newer applied version
    active = active_policy_version(test_db)
    assert active["version"] == second.version

    clear_policy_override()
    activated = activate_policy_version(test_db, "POLICY-TEST-A", actor="admin")
    assert activated["version"] == "POLICY-TEST-A"
    assert get_policy().uncertain_threshold == 0.30
    assert active_policy_version(test_db)["version"] == "POLICY-TEST-A"

    versions = list_policy_versions(test_db)
    assert [row["version"] for row in versions] == ["POLICY-TEST-B", "POLICY-TEST-A"]
    assert sum(1 for row in versions if row["applied"]) == 1


def test_preview_does_not_persist_a_version(test_db):
    alert = _decision(test_db, "9", 0.7)
    resolve_alert(test_db, alert.alert_id, "analyst", "MALICIOUS", "reviewed")

    result = recalibrate(test_db, apply=False)
    assert result["applied"] is False
    assert test_db.query(ConfidencePolicyVersion).count() == 0


def test_policy_version_endpoints(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_ROLE_KEYS", "admin=phase8-admin,analyst=phase8-analyst")
    monkeypatch.delenv("CAIRA_API_KEY", raising=False)
    def override_get_db():
        return test_db

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    try:
        save_policy_version(
            test_db,
            ConfidencePolicy(uncertain_threshold=0.35, malicious_threshold=0.8),
            samples=5,
            before_accuracy=0.5,
            after_accuracy=0.8,
            improvement=0.3,
            applied=True,
            actor="root",
            version="POLICY-API-1",
        )

        listed = client.get("/api/evaluation/policy/versions", headers={"X-API-Key": "phase8-admin"})
        assert listed.status_code == 200
        assert listed.json()["active"]["version"] == "POLICY-API-1"

        denied = client.post(
            "/api/evaluation/policy/versions/POLICY-API-1/activate",
            headers={"X-API-Key": "phase8-analyst", "X-Role": "admin"},
        )
        assert denied.status_code == 403

        activated = client.post(
            "/api/evaluation/policy/versions/POLICY-API-1/activate",
            headers={"X-API-Key": "phase8-admin", "X-Role": "analyst", "X-Actor": "forged-alias"},
        )
        assert activated.status_code == 200
        assert activated.json()["applied"] is True

        reloaded = client.post(
            "/api/evaluation/policy/reload",
            headers={"X-API-Key": "phase8-admin"},
        )
        assert reloaded.status_code == 200
        assert reloaded.json()["loaded"] is True
    finally:
        app.dependency_overrides.clear()
