"""
Health, readiness, and production configuration checks.
"""

import os
from typing import Any, Dict, List

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

from app.database import resolve_database_url

REQUIRED_TABLES = {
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
    "confidence_policy_versions",
    "operator_identities",
    "operator_sessions",
    "consumed_operator_assertions",
}


def liveness() -> Dict[str, Any]:
    return {"status": "ok", "service": "caira"}


def readiness_status(engine: Engine) -> Dict[str, Any]:
    """Ready only when the database answers and the expected tables exist."""
    checks: Dict[str, Any] = {"database": False, "schema": False}
    missing: List[str] = []
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        checks["database"] = True
        existing = set(inspect(engine).get_table_names())
        missing = sorted(REQUIRED_TABLES - existing)
        checks["schema"] = not missing
    except Exception as exc:  # pragma: no cover - defensive
        checks["error"] = str(exc)

    checks["missing_tables"] = missing
    checks["ready"] = checks["database"] and checks["schema"]
    return checks


def production_checks() -> Dict[str, Any]:
    """Non-fatal warnings for unsafe production configuration."""
    env = os.getenv("CAIRA_ENV", "development").lower()
    database_url = os.getenv("DATABASE_URL") or resolve_database_url()
    warnings: List[str] = []
    errors: List[str] = []

    if env == "production":
        role_keys = os.getenv("CAIRA_ROLE_KEYS", "").strip()
        api_key = os.getenv("CAIRA_API_KEY", "").strip()
        if database_url.startswith("sqlite"):
            errors.append("SQLite is not supported for production; configure PostgreSQL.")
        assertion_secret = os.getenv("CAIRA_OPERATOR_ASSERTION_SECRET", "")
        session_registry_secret = os.getenv("CAIRA_SESSION_REGISTRY_SECRET", "")
        trusted_issuer = os.getenv("CAIRA_TRUSTED_OIDC_ISSUER", "").strip()
        if trusted_issuer and len(session_registry_secret.encode()) < 32:
            errors.append("Configure a 32+ byte CAIRA_SESSION_REGISTRY_SECRET for the persistent OIDC session registry.")
        if not role_keys and len(assertion_secret.encode()) < 32:
            errors.append(
                "Configure CAIRA_ROLE_KEYS for service credentials or a 32+ byte CAIRA_OPERATOR_ASSERTION_SECRET for trusted operator assertions."
            )
        if not api_key and not role_keys and len(assertion_secret.encode()) < 32:
            warnings.append("No API authentication is configured.")
        if os.getenv("CAIRA_ALLOW_REAL_ACTIONS", "false").lower() == "true":
            warnings.append("CAIRA_ALLOW_REAL_ACTIONS is enabled; real containment is live.")
        if os.getenv("CAIRA_AUTO_CREATE_SCHEMA", "").lower() == "true":
            errors.append("CAIRA_AUTO_CREATE_SCHEMA must be disabled in production; use Alembic migrations.")

    return {
        "environment": env,
        "ok": not warnings and not errors,
        "warnings": warnings,
        "errors": errors,
    }
