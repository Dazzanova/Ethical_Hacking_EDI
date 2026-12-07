"""
Containment adapters — dry-run default, signed webhook, idempotent execution.
"""

import hashlib
import hmac
import json

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect

from app.database import get_db
from app.main import app
from app.models.domain import ActionExecution, Alert, Decision
from app.services.action_policy import execute_action
from app.services.containment.base import ActionContext, AdapterResult
from app.services.containment.registry import get_adapter
from app.services.containment.webhook import WebhookAdapter


def _alert(db, alert_id="ALT-ADP-1"):
    alert = Alert(
        alert_id=alert_id,
        type="Brute Force",
        severity="HIGH",
        source_ip="203.0.113.5",
        target_asset="ASSET-ADP",
        user="alice",
        status="ESCALATED",
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def test_registry_defaults_to_dry_run_and_rejects_unknown(monkeypatch):
    monkeypatch.delenv("CAIRA_ACTION_ADAPTER", raising=False)
    assert get_adapter().name == "dry_run"
    with pytest.raises(ValueError):
        get_adapter("teleport")


def test_webhook_requires_https_outside_localhost():
    with pytest.raises(ValueError):
        WebhookAdapter("http://example.com/hook", "secret")
    with pytest.raises(ValueError):
        WebhookAdapter("https://user:pass@example.com/hook", "secret")

    assert WebhookAdapter("https://example.com/hook", "secret").name == "webhook"
    assert WebhookAdapter("http://localhost:9000/hook", "secret").name == "webhook"


def test_webhook_signs_body_and_reports_reference(monkeypatch):
    captured = {}

    class FakeResponse:
        status_code = 200
        headers = {"X-CAIRA-Reference": "SOAR-42"}

        class Raw:
            def read(self, amount, decode_content=True):
                return b"accepted"

        raw = Raw()

    def fake_post(url, data, headers, **kwargs):
        captured.update({"url": url, "data": data, "headers": headers, **kwargs})
        return FakeResponse()

    monkeypatch.setattr("app.services.containment.webhook.requests.post", fake_post)
    adapter = WebhookAdapter("https://soar.example/hook", "topsecret", retries=0)

    result = adapter.execute(
        ActionContext(
            execution_id="ACT-1",
            idempotency_key="idem-1",
            alert_id="ALT-1",
            action="BLOCK_IP",
            target="203.0.113.5",
            confidence=0.9,
            approved_by="root",
        )
    )

    expected = hmac.new(b"topsecret", captured["data"], hashlib.sha256).hexdigest()
    assert result.ok is True
    assert result.reference == "SOAR-42"
    assert captured["headers"]["X-CAIRA-Signature"] == f"sha256={expected}"
    assert captured["headers"]["X-CAIRA-Idempotency-Key"] == "idem-1"
    assert json.loads(captured["data"])["action"] == "BLOCK_IP"
    assert captured["allow_redirects"] is False


def test_execute_with_dry_run_records_target_and_reference(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_ALLOW_REAL_ACTIONS", "true")
    monkeypatch.setenv("CAIRA_ACTION_ADAPTER", "dry_run")
    _alert(test_db, "ALT-ADP-DRY")

    result = execute_action(
        test_db,
        alert_id="ALT-ADP-DRY",
        action="ISOLATE_HOST",
        confidence=0.95,
        idempotency_key="adp-dry-1",
        asset_criticality=0.3,
    )

    assert result["status"] == "DRY_RUN"
    assert result["adapter"] == "dry_run"
    assert result["target"] == "ASSET-ADP"
    assert result["adapter_reference"].startswith("DRYRUN-")
    assert result["error"] is None


def test_adapter_runs_once_and_idempotency_blocks_replay(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_ALLOW_REAL_ACTIONS", "true")
    _alert(test_db, "ALT-ADP-EXEC")
    calls = []

    class FakeAdapter:
        name = "fake"

        def execute(self, context):
            calls.append(context)
            return AdapterResult(ok=True, reference="FW-99", detail="blocked")

    monkeypatch.setattr(
        "app.services.action_policy.get_adapter", lambda name=None: FakeAdapter()
    )

    first = execute_action(
        test_db,
        alert_id="ALT-ADP-EXEC",
        action="ISOLATE_HOST",
        confidence=0.95,
        idempotency_key="adp-exec-1",
        asset_criticality=0.3,
    )
    second = execute_action(
        test_db,
        alert_id="ALT-ADP-EXEC",
        action="ISOLATE_HOST",
        confidence=0.95,
        idempotency_key="adp-exec-1",
        asset_criticality=0.3,
    )

    assert first["status"] == "EXECUTED"
    assert first["adapter_reference"] == "FW-99"
    assert second["duplicate"] is True
    assert len(calls) == 1
    assert test_db.query(ActionExecution).count() == 1
    assert test_db.query(Alert).filter(Alert.alert_id == "ALT-ADP-EXEC").first().status == "CONTAINED"


def test_adapter_error_is_recorded_not_raised(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_ALLOW_REAL_ACTIONS", "true")
    _alert(test_db, "ALT-ADP-FAIL")

    class BrokenAdapter:
        name = "broken"

        def execute(self, context):
            raise RuntimeError("firewall unreachable")

    monkeypatch.setattr(
        "app.services.action_policy.get_adapter", lambda name=None: BrokenAdapter()
    )

    result = execute_action(
        test_db,
        alert_id="ALT-ADP-FAIL",
        action="BLOCK_IP",
        confidence=0.95,
        idempotency_key="adp-fail-1",
        asset_criticality=0.3,
    )

    assert result["status"] == "FAILED"
    assert "firewall unreachable" in result["error"]
    assert result["target"] == "203.0.113.5"


def test_actions_endpoints_expose_adapter_and_executions(test_db, monkeypatch):
    def override_get_db():
        return test_db

    monkeypatch.setenv("CAIRA_ALLOW_REAL_ACTIONS", "true")
    monkeypatch.setenv("CAIRA_ACTION_ADAPTER", "dry_run")
    monkeypatch.setenv("CAIRA_ROLE_KEYS", "admin=phase9-admin")
    monkeypatch.delenv("CAIRA_API_KEY", raising=False)
    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    _alert(test_db, "ALT-ADP-API")
    test_db.add(
        Decision(
            alert_id="ALT-ADP-API",
            confidence=0.95,
            classification="MALICIOUS",
            action="BLOCK_IP",
            decision_reason="test",
            cited_evidence="[]",
        )
    )
    test_db.commit()
    try:
        adapters = client.get("/api/actions/adapters", headers={"X-API-Key": "phase9-admin"})
        assert adapters.status_code == 200
        assert adapters.json()["configured"] == "dry_run"
        assert adapters.json()["real_actions_enabled"] is True

        executed = client.post(
            "/api/incidents/ALT-ADP-API/actions/execute",
            json={"action": "BLOCK_IP", "idempotency_key": "adp-api-1"},
            headers={"X-API-Key": "phase9-admin", "X-Role": "analyst"},
        )
        assert executed.status_code == 200
        assert executed.json()["status"] == "DRY_RUN"

        rows = client.get("/api/actions/executions", headers={"X-API-Key": "phase9-admin"}).json()
        assert rows[0]["adapter"] == "dry_run"
        assert rows[0]["target"] == "203.0.113.5"
    finally:
        app.dependency_overrides.clear()


def test_migration_adds_adapter_columns(tmp_path, monkeypatch):
    database_url = f"sqlite:///{tmp_path / 'adapter.db'}"
    config = Config("alembic.ini")
    config.set_main_option("sqlalchemy.url", database_url)
    monkeypatch.setenv("DATABASE_URL", database_url)
    command.upgrade(config, "head")

    engine = create_engine(database_url)
    try:
        columns = {col["name"] for col in inspect(engine).get_columns("action_executions")}
    finally:
        engine.dispose()
    assert {"target", "adapter", "adapter_reference", "error"} <= columns
