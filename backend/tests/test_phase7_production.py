"""
Phase 7 — production readiness.

Migrations create the full schema, readiness detects an incomplete database,
telemetry records investigations, and privacy helpers redact/retain by policy.
"""

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect

from app.database import get_db
from app.main import _auto_create_schema, app
from app.models.domain import AlertRecord
from app.services.health import production_checks, readiness_status
from app.services.observability import metrics, investigation_span
from app.services.privacy import redact_payload, retention_report

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def _alembic_config(database_url: str) -> Config:
    config = Config(str(BACKEND_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND_ROOT / "migrations"))
    config.set_main_option("sqlalchemy.url", database_url)
    return config


def test_alembic_upgrade_creates_full_schema(tmp_path, monkeypatch):
    database_url = f"sqlite:///{tmp_path / 'migrated.db'}"
    monkeypatch.setenv("DATABASE_URL", database_url)

    command.upgrade(_alembic_config(database_url), "head")

    engine = create_engine(database_url)
    try:
        tables = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()

    assert {
        "alerts",
        "tool_calls",
        "evidence",
        "decisions",
        "audit_trails",
        "scenarios",
        "evaluations",
        "incidents",
        "action_executions",
        "analyst_feedback",
    } <= tables


def test_readiness_detects_empty_database(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'empty.db'}")
    try:
        checks = readiness_status(engine)
    finally:
        engine.dispose()
    assert checks["database"] is True
    assert checks["schema"] is False
    assert checks["ready"] is False
    assert "alerts" in checks["missing_tables"]


def test_readiness_true_for_initialised_database(test_db):
    checks = readiness_status(test_db.get_bind())
    assert checks["ready"] is True
    assert checks["missing_tables"] == []


def test_auto_create_is_gated_in_production(monkeypatch):
    monkeypatch.delenv("CAIRA_AUTO_CREATE_SCHEMA", raising=False)
    monkeypatch.setenv("CAIRA_ENV", "production")
    monkeypatch.setenv(
        "DATABASE_URL", "postgresql+psycopg://user:pass@localhost/caira"
    )
    assert _auto_create_schema() is False

    monkeypatch.setenv("CAIRA_AUTO_CREATE_SCHEMA", "true")
    assert _auto_create_schema() is True


def test_production_checks_warn_on_unsafe_config(monkeypatch):
    monkeypatch.setenv("CAIRA_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///./caira.db")
    monkeypatch.delenv("CAIRA_API_KEY", raising=False)
    monkeypatch.delenv("CAIRA_ROLE_KEYS", raising=False)
    result = production_checks()
    assert result["ok"] is False
    assert any("SQLite" in warning for warning in result["warnings"])
    assert any("unauthenticated" in warning for warning in result["warnings"])


def test_telemetry_records_success_and_failure():
    before = metrics.snapshot()["counters"].get("investigations.success", 0)
    with investigation_span("ALT-TEL-1") as span:
        span["confidence"] = 0.9
        span["classification"] = "MALICIOUS"
    snapshot = metrics.snapshot()
    assert snapshot["counters"]["investigations.success"] == before + 1
    assert snapshot["latency_ms"]["count"] >= 1
    assert any(item["alert_id"] == "ALT-TEL-1" for item in snapshot["recent_investigations"])

    with pytest.raises(RuntimeError):
        with investigation_span("ALT-TEL-2"):
            raise RuntimeError("boom")
    assert metrics.snapshot()["counters"]["investigations.error"] >= 1


def test_privacy_redacts_pii_and_reports_retention(test_db):
    redacted = redact_payload(
        {
            "user": "alice",
            "email": "alice@example.com",
            "note": "contact alice@example.com with token ghp_1234567890abcdef",
            "nested": [{"password": "hunter2"}],
        }
    )
    assert redacted["user"] == "[redacted]"
    assert redacted["email"] == "[redacted]"
    assert "alice@example.com" not in redacted["note"]
    assert "ghp_" not in redacted["note"]
    assert redacted["nested"][0]["password"] == "[redacted]"

    old = AlertRecord(
        alert_id="ALT-OLD-RET",
        type="Log Anomaly",
        severity="LOW",
        source_ip="10.1.1.1",
        target_asset="ASSET-OLD",
        user="bob",
        created_at=datetime.now(timezone.utc) - timedelta(days=365),
    )
    test_db.add(old)
    test_db.commit()

    report = retention_report(test_db, days=90)
    assert report["eligible_alerts"] >= 1
    assert report["audit_retention"] == "permanent"
    assert "redacted" in report["policy"]


def test_health_and_operations_endpoints(test_db):
    def override_get_db():
        return test_db

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)
    try:
        assert client.get("/health").status_code == 200
        ready = client.get("/ready")
        assert ready.status_code == 200
        assert ready.json()["ready"] is True

        telemetry = client.get("/api/telemetry")
        assert telemetry.status_code == 200
        assert "counters" in telemetry.json()

        retention = client.get("/api/privacy/retention")
        assert retention.status_code == 200
        assert retention.json()["retention_days"] >= 1

        redacted = client.post(
            "/api/privacy/redact",
            json={"user": "alice", "note": "alice@example.com"},
        )
        assert redacted.status_code == 200
        assert redacted.json()["redacted"]["user"] == "[redacted]"
    finally:
        app.dependency_overrides.clear()


POSTGRES_URL = os.getenv("CAIRA_POSTGRES_URL")


@pytest.mark.skipif(not POSTGRES_URL, reason="Set CAIRA_POSTGRES_URL for Postgres integration")
def test_postgres_migrations_apply():
    command.upgrade(_alembic_config(POSTGRES_URL), "head")
    engine = create_engine(POSTGRES_URL)
    try:
        tables = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
    assert "alerts" in tables and "audit_trails" in tables
