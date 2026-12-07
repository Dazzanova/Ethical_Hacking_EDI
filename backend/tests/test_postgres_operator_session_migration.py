"""Inspect the Alembic-created auth schema on a real PostgreSQL database."""

import os

import pytest
from sqlalchemy import create_engine, inspect, text

PG_URL = os.getenv("CAIRA_TEST_POSTGRES_URL")
REQUIRE_POSTGRES = os.getenv("CAIRA_REQUIRE_POSTGRES_TESTS") == "1"

if REQUIRE_POSTGRES and not PG_URL:
    raise RuntimeError("CAIRA_REQUIRE_POSTGRES_TESTS=1 requires CAIRA_TEST_POSTGRES_URL")
if PG_URL and not PG_URL.startswith(("postgresql://", "postgresql+psycopg://")):
    raise RuntimeError("PostgreSQL authentication tests require a PostgreSQL URL, not SQLite")

pytestmark = pytest.mark.skipif(not PG_URL, reason="CAIRA_TEST_POSTGRES_URL is not configured")


def test_alembic_head_and_operator_session_constraints_are_applied():
    engine = create_engine(PG_URL, pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            assert connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == "a4d91f6c2b80"
        schema = inspect(engine)
        tables = set(schema.get_table_names())
        assert {"operator_identities", "operator_sessions", "consumed_operator_assertions"} <= tables

        identity_indexes = {row["name"]: row for row in schema.get_indexes("operator_identities")}
        assert identity_indexes["ix_operator_identities_operator_id"]["unique"] is True

        session_columns = {row["name"]: row for row in schema.get_columns("operator_sessions")}
        assert {
            "session_id_hash", "operator_id", "issuer", "role", "csrf_hash",
            "created_at", "last_activity_at", "absolute_expires_at", "idle_expires_at",
            "revoked_at", "revoked_by", "revoke_reason",
        } <= set(session_columns)
        assert session_columns["session_id_hash"]["nullable"] is False
        assert session_columns["csrf_hash"]["nullable"] is False
        assert any(
            fk["referred_table"] == "operator_identities"
            and fk["constrained_columns"] == ["operator_id"]
            and fk["referred_columns"] == ["operator_id"]
            for fk in schema.get_foreign_keys("operator_sessions")
        )
        session_indexes = {row["name"]: row for row in schema.get_indexes("operator_sessions")}
        assert session_indexes["ix_operator_sessions_session_id_hash"]["unique"] is True
        assert {"ix_operator_sessions_operator_id", "ix_operator_sessions_absolute_expires_at",
                "ix_operator_sessions_idle_expires_at", "ix_operator_sessions_revoked_at"} <= set(session_indexes)

        assertion_indexes = {row["name"]: row for row in schema.get_indexes("consumed_operator_assertions")}
        assert assertion_indexes["ix_consumed_operator_assertions_jti_hash"]["unique"] is True
        assert "ix_consumed_operator_assertions_expires_at" in assertion_indexes
    finally:
        engine.dispose()
