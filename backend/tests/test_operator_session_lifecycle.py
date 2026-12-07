"""Persistent OIDC session lifecycle, revocation, and service-auth regressions."""

import base64
import hashlib
import hmac
import json
import time
import uuid

from fastapi.testclient import TestClient

from app.database import get_db
from app.main import app
from app.models.domain import OperatorIdentity, OperatorSession
from app.services.operator_sessions import (
    create_session,
    revoke_operator_sessions,
    revoke_session,
    update_operator,
    utcnow,
    validate_session,
)

REGISTRY_SECRET = "session-registry-test-secret-at-least-32-bytes"
ASSERTION_SECRET = "operator-assertion-test-secret-at-least-32-bytes"
ISSUER = "https://idp.example.test"


def seed_session(db, *, token="opaque-session-token-very-long-unique", csrf="csrf-random-value-unique", role="analyst"):
    create_session(
        db, session_token=token, csrf_token=csrf, issuer=ISSUER,
        subject="operator-001", role=role, name="Operator One",
    )
    return token, csrf, f"{ISSUER}|operator-001"


def make_assertion(operator_id: str, role: str = "admin") -> str:
    now = int(time.time())
    encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b"=").decode()
    header = encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    claims = encode(json.dumps({
        "iss": "caira-web-bff", "aud": "caira-api", "sub": operator_id,
        "operator_id": operator_id, "role": role, "name": "Administrator",
        "iat": now, "exp": now + 60, "jti": uuid.uuid4().hex,
    }).encode())
    body = f"{header}.{claims}"
    signature = encode(hmac.new(ASSERTION_SECRET.encode(), body.encode(), hashlib.sha256).digest())
    return f"{body}.{signature}"


def client_for(db):
    app.dependency_overrides[get_db] = lambda: db
    return TestClient(app)


def test_session_creation_stores_only_hash_and_validates_activity(test_db):
    token, csrf, operator_id = seed_session(test_db)
    row = test_db.query(OperatorSession).one()
    assert row.session_id_hash == hashlib.sha256(token.encode()).hexdigest()
    assert token not in row.session_id_hash
    assert row.operator_id == operator_id
    assert row.created_at <= row.last_activity_at < row.absolute_expires_at
    assert row.idle_expires_at <= row.absolute_expires_at
    assert validate_session(test_db, session_token=token, csrf_token=csrf)["role"] == "analyst"
    assert test_db.query(OperatorSession).one().last_activity_at >= row.last_activity_at


def test_logout_revocation_rejects_reuse_of_copied_cookie(test_db):
    token, csrf, _ = seed_session(test_db)
    assert revoke_session(test_db, token, csrf_token=csrf, revoked_by="operator-logout", reason="logout")
    row = test_db.query(OperatorSession).one()
    assert row.revoked_by == "operator-logout"
    assert row.revoke_reason == "logout"
    assert validate_session(test_db, session_token=token, csrf_token=csrf) is None
    assert not revoke_session(test_db, token, csrf_token=csrf, revoked_by="operator-logout", reason="logout")


def test_idle_and_absolute_expirations_are_enforced(test_db):
    idle_token, idle_csrf, _ = seed_session(test_db, token="idle-session-token-value", csrf="idle-csrf-token-value")
    idle = test_db.query(OperatorSession).filter_by(session_id_hash=hashlib.sha256(idle_token.encode()).hexdigest()).one()
    idle.idle_expires_at = utcnow().replace(year=utcnow().year - 1)
    test_db.commit()
    assert validate_session(test_db, session_token=idle_token, csrf_token=idle_csrf) is None
    assert idle.revoked_at is not None

    absolute_token, absolute_csrf, _ = seed_session(test_db, token="absolute-session-token", csrf="absolute-csrf-token")
    absolute = test_db.query(OperatorSession).filter_by(session_id_hash=hashlib.sha256(absolute_token.encode()).hexdigest()).one()
    absolute.absolute_expires_at = utcnow().replace(year=utcnow().year - 1)
    test_db.commit()
    assert validate_session(test_db, session_token=absolute_token, csrf_token=absolute_csrf) is None
    assert absolute.revoked_at is not None


def test_new_oidc_login_role_change_invalidates_old_session(test_db):
    old_token, old_csrf, operator_id = seed_session(
        test_db, token="old-role-session-token-value", csrf="old-role-csrf-token-value", role="analyst"
    )
    create_session(
        test_db,
        session_token="new-role-session-token-value",
        csrf_token="new-role-csrf-token-value",
        issuer=ISSUER,
        subject="operator-001",
        role="tier2",
        name="Operator One",
    )
    old_row = test_db.query(OperatorSession).filter_by(
        session_id_hash=hashlib.sha256(old_token.encode()).hexdigest()
    ).one()
    assert old_row.revoked_by == "oidc-role-change"
    assert validate_session(test_db, session_token=old_token, csrf_token=old_csrf) is None
    assert validate_session(
        test_db, session_token="new-role-session-token-value", csrf_token="new-role-csrf-token-value"
    )["role"] == "tier2"
    assert test_db.query(OperatorIdentity).filter_by(operator_id=operator_id).one().role == "tier2"


def test_role_change_and_deprovisioning_revoke_existing_sessions(test_db):
    token, csrf, operator_id = seed_session(test_db, token="role-change-session-token", csrf="role-change-csrf-token")
    changed = update_operator(test_db, operator_id=operator_id, updated_by="admin-1", role="tier2")
    assert changed["role"] == "tier2"
    assert validate_session(test_db, session_token=token, csrf_token=csrf) is None
    row = test_db.query(OperatorSession).one()
    assert row.revoked_at is not None
    assert row.revoke_reason == "operator authorization changed"

    create_session(
        test_db, session_token="post-role-session-token", csrf_token="post-role-csrf-token",
        issuer=ISSUER, subject="operator-001", role="tier2", name="Operator One",
    )
    update_operator(test_db, operator_id=operator_id, updated_by="admin-1", active=False)
    assert validate_session(
        test_db, session_token="post-role-session-token", csrf_token="post-role-csrf-token"
    ) is None
    try:
        create_session(
            test_db, session_token="blocked-login-session", csrf_token="blocked-login-csrf",
            issuer=ISSUER, subject="operator-001", role="tier2", name="Operator One",
        )
    except PermissionError as exc:
        assert "deprovisioned" in str(exc)
    else:
        raise AssertionError("deprovisioned account unexpectedly received a session")


def test_admin_can_revoke_sessions_and_deprovision_operator(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_OPERATOR_ASSERTION_SECRET", ASSERTION_SECRET)
    monkeypatch.delenv("CAIRA_ROLE_KEYS", raising=False)
    monkeypatch.delenv("CAIRA_API_KEY", raising=False)
    token, csrf, operator_id = seed_session(test_db, token="admin-revoke-session", csrf="admin-revoke-csrf")
    client = client_for(test_db)
    try:
        response = client.post(
            "/api/admin/operators/sessions/revoke",
            json={"operator_id": operator_id},
            headers={"X-Operator-Assertion": make_assertion(f"{ISSUER}|admin-1")},
        )
        assert response.status_code == 200, response.text
        assert response.json()["revoked_sessions"] == 1
        assert validate_session(test_db, session_token=token, csrf_token=csrf) is None

        authorization = client.post(
            "/api/admin/operators/authorization",
            json={"operator_id": operator_id, "active": False},
            headers={"X-Operator-Assertion": make_assertion(f"{ISSUER}|admin-1")},
        )
        assert authorization.status_code == 200, authorization.text
        assert authorization.json()["active"] is False
    finally:
        app.dependency_overrides.clear()


def test_internal_registry_requires_private_server_credential(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_SESSION_REGISTRY_SECRET", REGISTRY_SECRET)
    client = client_for(test_db)
    payload = {
        "session_token": "internal-registry-session-token",
        "csrf_token": "internal-registry-csrf-token",
        "issuer": ISSUER,
        "subject": "internal-operator",
        "role": "analyst",
        "name": "Internal Operator",
    }
    try:
        denied = client.post("/internal/auth/sessions", json=payload)
        assert denied.status_code == 401
        created = client.post(
            "/internal/auth/sessions", json=payload,
            headers={"X-Session-Registry-Key": REGISTRY_SECRET},
        )
        assert created.status_code == 200, created.text
        assert "internal-registry-session-token" not in json.dumps(created.json())
    finally:
        app.dependency_overrides.clear()


def test_service_api_key_auth_remains_independent_of_operator_assertion_replay(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_ROLE_KEYS", "analyst=worker-service-secret")
    monkeypatch.delenv("CAIRA_OPERATOR_ASSERTION_SECRET", raising=False)
    client = client_for(test_db)
    try:
        first = client.get("/api/alerts", headers={"X-API-Key": "worker-service-secret"})
        second = client.get("/api/alerts", headers={"X-API-Key": "worker-service-secret"})
        assert first.status_code == 200
        assert second.status_code == 200
    finally:
        app.dependency_overrides.clear()
