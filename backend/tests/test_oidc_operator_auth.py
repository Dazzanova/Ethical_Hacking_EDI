"""Backend trust-boundary and operator audit-attribution tests."""

import base64
import hashlib
import hmac
import json
import time
import uuid

from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app
from app.models.domain import AlertRecord, AuditTrailRow, DecisionRecord
from app.services.containment_candidates import maybe_create_candidate

SECRET = "unit-test-operator-assertion-secret-longer-than-32-bytes"
ISSUER = "caira-web-bff"
AUDIENCE = "caira-api"


def assertion(operator_id="https://idp.example|operator-1", role="admin", *, now=None, secret=SECRET):
    now = int(time.time()) if now is None else int(now)
    encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b"=").decode()
    header = encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    claims = encode(json.dumps({
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": operator_id,
        "operator_id": operator_id,
        "role": role,
        "name": "Operator One",
        "iat": now,
        "exp": now + 60,
        "jti": uuid.uuid4().hex,
    }).encode())
    body = f"{header}.{claims}"
    signature = encode(hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest())
    return f"{body}.{signature}"


def add_alert(db, alert_id="AUTH-1"):
    alert = AlertRecord(
        alert_id=alert_id,
        type="Suspicious Login",
        severity="HIGH",
        source_ip="203.0.113.9",
        destination_ip="10.0.0.1",
        target_asset="host-auth-1",
        user="operator-user",
        status="INGESTED",
    )
    db.add(alert)
    db.commit()
    return alert


def client_for(db):
    def override_db():
        return db
    app.dependency_overrides[get_db] = override_db
    return TestClient(app)


def test_invalid_tampered_and_expired_assertions_are_rejected(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_OPERATOR_ASSERTION_SECRET", SECRET)
    monkeypatch.delenv("CAIRA_ROLE_KEYS", raising=False)
    monkeypatch.delenv("CAIRA_API_KEY", raising=False)
    client = client_for(test_db)
    try:
        valid = assertion()
        parts = valid.split(".")
        tampered = f"{parts[0]}.{parts[1]}.{parts[2][:-2]}aa"
        expired = assertion(now=int(time.time()) - 120)
        for token in (tampered, expired):
            response = client.get("/api/alerts", headers={"X-Operator-Assertion": token})
            assert response.status_code == 401
    finally:
        app.dependency_overrides.clear()


def test_backend_assertion_is_single_use_and_replay_is_rejected(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_OPERATOR_ASSERTION_SECRET", SECRET)
    monkeypatch.delenv("CAIRA_ROLE_KEYS", raising=False)
    monkeypatch.delenv("CAIRA_API_KEY", raising=False)
    client = client_for(test_db)
    token = assertion(role="analyst")
    try:
        first = client.get("/api/alerts", headers={"X-Operator-Assertion": token})
        replay = client.get("/api/alerts", headers={"X-Operator-Assertion": token})
        assert first.status_code == 200
        assert replay.status_code == 401
        assert "already used" in replay.json()["detail"]
    finally:
        app.dependency_overrides.clear()


def test_forged_actor_and_role_headers_never_escalate_local_analyst(test_db, monkeypatch):
    monkeypatch.delenv("CAIRA_OPERATOR_ASSERTION_SECRET", raising=False)
    monkeypatch.delenv("CAIRA_ROLE_KEYS", raising=False)
    monkeypatch.delenv("CAIRA_API_KEY", raising=False)
    monkeypatch.setenv("CAIRA_ALLOW_REAL_ACTIONS", "true")
    add_alert(test_db)
    client = client_for(test_db)
    try:
        response = client.post(
            "/api/incidents/AUTH-1/actions/execute",
            json={"action": "BLOCK_IP", "idempotency_key": "forged-actor-action"},
            headers={"X-Actor": "victim-admin", "X-Role": "admin"},
        )
        assert response.status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_authenticated_operator_is_attributed_to_audit_and_queued_job(test_db, monkeypatch):
    operator_id = "https://idp.example|stable-123"
    monkeypatch.setenv("CAIRA_OPERATOR_ASSERTION_SECRET", SECRET)
    monkeypatch.delenv("CAIRA_ROLE_KEYS", raising=False)
    monkeypatch.delenv("CAIRA_API_KEY", raising=False)
    add_alert(test_db, "AUTH-AUDIT")
    client = client_for(test_db)
    try:
        token = assertion(operator_id, "analyst")
        escalated = client.post(
            "/api/incidents/AUTH-AUDIT/escalate",
            headers={"X-Operator-Assertion": token, "X-Actor": "forged-alias", "X-Role": "admin"},
        )
        assert escalated.status_code == 200
        event = test_db.query(AuditTrailRow).filter_by(
            alert_id="AUTH-AUDIT", event_type="INCIDENT_ESCALATED"
        ).one()
        content = json.loads(event.event_content)
        assert content["operator_id"] == operator_id
        assert content["role"] == "analyst"
        assert content["actor"] == "Operator One"

        queued = client.post(
            "/api/incidents/AUTH-AUDIT/investigate",
            headers={"X-Operator-Assertion": assertion(operator_id, "analyst"), "Idempotency-Key": "operator-job-1"},
            json={"scoring_method": "WEIGHTED_TRUST"},
        )
        assert queued.status_code == 202
        body = queued.json()
        from app.models.domain import InvestigationJob
        job = test_db.query(InvestigationJob).filter_by(job_id=body["job_id"]).one()
        assert job.requested_by == operator_id
        assert job.requested_by_role == "analyst"
        queue_event = test_db.query(AuditTrailRow).filter_by(
            alert_id="AUTH-AUDIT", event_type="INVESTIGATION_QUEUED"
        ).one()
        assert json.loads(queue_event.event_content)["operator_id"] == operator_id
    finally:
        app.dependency_overrides.clear()


def test_candidate_initiator_cannot_approve_and_unattributed_candidate_fails_closed(test_db, monkeypatch):
    monkeypatch.delenv("CAIRA_ALLOW_REAL_ACTIONS", raising=False)
    monkeypatch.setenv("CAIRA_OPERATOR_ASSERTION_SECRET", SECRET)
    monkeypatch.delenv("CAIRA_ROLE_KEYS", raising=False)
    alert = add_alert(test_db, "AUTH-CANDIDATE")
    decision = DecisionRecord(
        alert_id=alert.alert_id,
        confidence=0.8,
        classification="UNCERTAIN",
        action="ESCALATE",
        decision_reason="high severity ambiguous activity",
        cited_evidence="[]",
    )
    test_db.add(decision)
    test_db.commit()
    candidate = maybe_create_candidate(test_db, alert, decision, ["lsass_memory_dump"])
    candidate.initiator_id = "https://idp.example|initiator"
    test_db.commit()
    client = client_for(test_db)
    try:
        self_approval = client.post(
            f"/api/containment-candidates/{candidate.candidate_id}/approve",
            headers={"X-Operator-Assertion": assertion(candidate.initiator_id, "tier2")},
            json={},
        )
        assert self_approval.status_code == 403
        assert "own containment candidate" in self_approval.json()["detail"]

        no_initiator = maybe_create_candidate(test_db, alert, decision, ["lsass_memory_dump"])
        # Creation is idempotent per alert, so the same candidate is returned;
        # emulate a legacy record with unavailable attribution explicitly.
        no_initiator.initiator_id = None
        test_db.commit()
        blocked = client.post(
            f"/api/containment-candidates/{candidate.candidate_id}/approve",
            headers={"X-Operator-Assertion": assertion("https://idp.example|independent", "tier2")},
            json={},
        )
        assert blocked.status_code == 403
        assert "no recorded initiator" in blocked.json()["detail"]
    finally:
        app.dependency_overrides.clear()


def test_critical_block_ip_requires_distinct_approval(test_db, monkeypatch):
    from app.services.action_policy import evaluate_action

    policy = evaluate_action(
        "BLOCK_IP", confidence=0.95, asset_criticality=0.95,
        approved_by="operator-a", initiated_by="operator-a",
    )
    assert policy["approval_required"] is True
    assert policy["authorized"] is False
    assert "other than the initiator" in policy["reason"]
