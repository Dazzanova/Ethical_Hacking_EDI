"""Credential-bound RBAC: API keys determine roles, X-Role is not trusted."""

import csv
import io

from fastapi.testclient import TestClient
from starlette.requests import Request

from app.database import get_db
from app.main import _safety_guard, app
from app.models.domain import Alert, AuditTrail, Decision
from app.services.health import production_checks
from app.services.identity import get_actor, parse_role_keys

ADMIN_KEY = "admin-secret-key"
TIER2_KEY = "tier2-secret-key"
ANALYST_KEY = "analyst-secret-key"


def _actor_request(role: str) -> Request:
    request = Request(
        {"type": "http", "method": "GET", "path": "/", "headers": []}
    )
    request.state.role = role
    return request


def _alert(db, alert_id="ALT-RBAC-2"):
    db.add(
        Alert(
            alert_id=alert_id,
            type="Brute Force",
            severity="HIGH",
            source_ip="203.0.113.9",
            target_asset="ASSET-RBAC",
            user="bob",
            status="ESCALATED",
        )
    )
    db.add(
        Decision(
            alert_id=alert_id,
            confidence=0.95,
            classification="MALICIOUS",
            action="BLOCK_IP",
            decision_reason="test",
            cited_evidence="[]",
        )
    )
    db.commit()


def _client(db):
    def override_get_db():
        return db

    app.dependency_overrides[get_db] = override_get_db
    return TestClient(app)


def test_parse_role_keys_ignores_malformed_and_unknown_roles():
    parsed = parse_role_keys(
        "admin=a1, tier2=b2, analyst=c3, wizard=d4, broken, =empty, admin="
    )
    assert parsed == {"a1": "admin", "b2": "tier2", "c3": "analyst"}


def test_bound_service_actor_ignores_caller_identity_headers():
    actor = get_actor(_actor_request("tier2"))
    assert actor.role == "tier2"
    assert actor.name == "tier2@service-key"
    assert actor.operator_id == "service:tier2"
    assert actor.identity_type == "service"


def test_admin_key_executes_even_with_analyst_header(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_ALLOW_REAL_ACTIONS", "true")
    monkeypatch.setenv("CAIRA_ACTION_ADAPTER", "dry_run")
    monkeypatch.setenv(
        "CAIRA_ROLE_KEYS",
        f"admin={ADMIN_KEY},tier2={TIER2_KEY},analyst={ANALYST_KEY}",
    )
    monkeypatch.delenv("CAIRA_API_KEY", raising=False)
    _alert(test_db, "ALT-RBAC-ADMIN")
    client = _client(test_db)
    try:
        response = client.post(
            "/api/incidents/ALT-RBAC-ADMIN/actions/execute",
            json={"action": "BLOCK_IP", "idempotency_key": "rbac-admin-1"},
            headers={"X-API-Key": ADMIN_KEY, "X-Role": "analyst"},
        )
        assert response.status_code == 200
        assert response.json()["status"] == "DRY_RUN"
    finally:
        app.dependency_overrides.clear()


def test_analyst_key_cannot_claim_admin(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_ALLOW_REAL_ACTIONS", "true")
    monkeypatch.setenv("CAIRA_ROLE_KEYS", f"admin={ADMIN_KEY},analyst={ANALYST_KEY}")
    _alert(test_db, "ALT-RBAC-ANALYST")
    client = _client(test_db)
    try:
        response = client.post(
            "/api/incidents/ALT-RBAC-ANALYST/actions/execute",
            json={"action": "BLOCK_IP", "idempotency_key": "rbac-analyst-1"},
            headers={"X-API-Key": ANALYST_KEY, "X-Role": "admin"},
        )
        assert response.status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_missing_or_invalid_key_is_rejected_for_mutations(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_ROLE_KEYS", f"admin={ADMIN_KEY}")
    client = _client(test_db)
    try:
        missing = client.post(
            "/api/incidents/ALT-RBAC-NONE/actions/simulate",
            json={"action": "BLOCK_IP", "idempotency_key": "rbac-none-1"},
        )
        assert missing.status_code == 401

        invalid = client.post(
            "/api/incidents/ALT-RBAC-NONE/actions/simulate",
            json={"action": "BLOCK_IP", "idempotency_key": "rbac-none-2"},
            headers={"X-API-Key": "wrong-key", "X-Role": "admin"},
        )
        assert invalid.status_code == 401

        # Reads remain available without a key.
        assert client.get("/health").status_code == 200
    finally:
        app.dependency_overrides.clear()


def test_role_keys_take_precedence_over_shared_api_key(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_API_KEY", "shared-key")
    monkeypatch.setenv("CAIRA_ROLE_KEYS", f"admin={ADMIN_KEY}")
    client = _client(test_db)
    try:
        response = client.post(
            "/api/incidents/ALT-RBAC-X/actions/simulate",
            json={"action": "BLOCK_IP", "idempotency_key": "rbac-x-1"},
            headers={"X-API-Key": "shared-key", "X-Role": "admin"},
        )
        assert response.status_code == 401
    finally:
        app.dependency_overrides.clear()


def test_without_credentials_forged_role_header_cannot_escalate(test_db, monkeypatch):
    monkeypatch.delenv("CAIRA_ROLE_KEYS", raising=False)
    monkeypatch.delenv("CAIRA_API_KEY", raising=False)
    monkeypatch.setenv("CAIRA_ALLOW_REAL_ACTIONS", "true")
    _alert(test_db, "ALT-RBAC-LEGACY")
    client = _client(test_db)
    try:
        response = client.post(
            "/api/incidents/ALT-RBAC-LEGACY/actions/execute",
            json={"action": "BLOCK_IP", "idempotency_key": "rbac-legacy-1"},
            headers={"X-Actor": "forged-admin", "X-Role": "admin"},
        )
        assert response.status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_production_fails_closed_when_roles_are_not_bound(monkeypatch):
    monkeypatch.setenv("CAIRA_ENV", "production")
    monkeypatch.setenv("CAIRA_API_KEY", ADMIN_KEY)
    monkeypatch.delenv("CAIRA_ROLE_KEYS", raising=False)
    checks = production_checks()
    assert any("CAIRA_ROLE_KEYS" in error or "CAIRA_OPERATOR_ASSERTION_SECRET" in error for error in checks["errors"])


def test_production_accepts_bound_role_keys(monkeypatch):
    monkeypatch.setenv("CAIRA_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://user:pass@db/caira")
    monkeypatch.delenv("CAIRA_API_KEY", raising=False)
    monkeypatch.setenv("CAIRA_ROLE_KEYS", f"admin={ADMIN_KEY}")
    checks = production_checks()
    assert not checks["errors"]
    assert not any("CAIRA_ROLE_KEYS" in warning for warning in checks["warnings"])


def test_role_bound_credentials_protect_sensitive_reads(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_ROLE_KEYS", f"admin={ADMIN_KEY}")
    client = _client(test_db)
    try:
        assert client.get("/api/alerts").status_code == 401
        allowed = client.get("/api/alerts", headers={"X-API-Key": ADMIN_KEY})
        assert allowed.status_code == 200
        assert client.get("/health").status_code == 200
    finally:
        app.dependency_overrides.clear()


def test_legacy_containment_is_gated_and_audited(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_ROLE_KEYS", f"analyst={ANALYST_KEY}")
    _alert(test_db, "ALT-RBAC-LEGACY-CONTAIN")
    test_db.query(Decision).filter_by(alert_id="ALT-RBAC-LEGACY-CONTAIN").delete()
    test_db.commit()
    client = _client(test_db)
    try:
        denied = client.post(
            "/api/incidents/ALT-RBAC-LEGACY-CONTAIN/simulate-containment",
            json={"action": "ISOLATE_HOST", "idempotency_key": "legacy-action-1"},
            headers={"X-API-Key": ANALYST_KEY, "X-Role": "admin"},
        )
        assert denied.status_code == 200
        assert denied.json()["status"] == "DENIED"
        assert test_db.query(Alert).filter_by(alert_id="ALT-RBAC-LEGACY-CONTAIN").one().status == "ESCALATED"
        assert test_db.query(AuditTrail).filter_by(
            alert_id="ALT-RBAC-LEGACY-CONTAIN", event_type="ACTION_SIMULATION_REQUESTED"
        ).count() == 1
    finally:
        app.dependency_overrides.clear()


def test_legacy_escalation_requires_permission_and_records_audit(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_ROLE_KEYS", f"analyst={ANALYST_KEY}")
    _alert(test_db, "ALT-RBAC-ESCALATE")
    alert = test_db.query(Alert).filter_by(alert_id="ALT-RBAC-ESCALATE").one()
    alert.status = "INGESTED"
    test_db.commit()
    client = _client(test_db)
    try:
        response = client.post(
            "/api/incidents/ALT-RBAC-ESCALATE/escalate",
            headers={"X-API-Key": ANALYST_KEY, "X-Actor": "forged-user"},
        )
        assert response.status_code == 200
        assert test_db.query(Alert).filter_by(alert_id="ALT-RBAC-ESCALATE").one().status == "ESCALATED"
        assert test_db.query(AuditTrail).filter_by(
            alert_id="ALT-RBAC-ESCALATE", event_type="INCIDENT_ESCALATED"
        ).count() == 1
        assert response.json()["analyst_brief"]["classification"] == "MALICIOUS"
    finally:
        app.dependency_overrides.clear()


def test_incident_csv_is_escaped_and_formula_safe(test_db):
    _alert(test_db, "ALT-CSV")
    alert = test_db.query(Alert).filter_by(alert_id="ALT-CSV").one()
    alert.type = '=HYPERLINK("http://untrusted.invalid","click"),\nInjected'
    test_db.commit()
    client = _client(test_db)
    try:
        response = client.get("/api/reports/incident")
        assert response.status_code == 200
        rows = list(csv.reader(io.StringIO(response.text)))
        assert len(rows[1]) == 7
        assert rows[1][1].startswith("'=")
        assert rows[1][1].endswith("Injected")
    finally:
        app.dependency_overrides.clear()


def test_safety_guard_reflects_action_posture(monkeypatch):
    monkeypatch.setenv("CAIRA_ALLOW_REAL_ACTIONS", "false")
    monkeypatch.setenv("CAIRA_ACTION_ADAPTER", "webhook")
    assert _safety_guard().startswith("SIMULATION-FIRST")

    monkeypatch.setenv("CAIRA_ALLOW_REAL_ACTIONS", "true")
    guard = _safety_guard()
    assert guard.startswith("REAL ACTIONS ENABLED")
    assert "adapter=webhook" in guard
    assert ADMIN_KEY not in guard
