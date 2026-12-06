"""
Health, readiness, and production configuration checks.
"""

import os
from typing import Any, Dict, List

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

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
    database_url = os.getenv("DATABASE_URL", "")
    warnings: List[str] = []

    if env == "production":
        role_keys = os.getenv("CAIRA_ROLE_KEYS", "").strip()
        api_key = os.getenv("CAIRA_API_KEY", "").strip()
        if database_url.startswith("sqlite"):
            warnings.append("SQLite is not supported for production; use PostgreSQL.")
        if not role_keys and not api_key:
            warnings.append(
                "No authentication is configured; mutating endpoints are unauthenticated."
            )
        elif not role_keys:
            warnings.append(
                "CAIRA_ROLE_KEYS is not set; X-Role is trusted, so any API-key "
                "holder can claim admin."
            )
        if os.getenv("CAIRA_ALLOW_REAL_ACTIONS", "false").lower() == "true":
            warnings.append("CAIRA_ALLOW_REAL_ACTIONS is enabled; real containment is live.")
        if os.getenv("CAIRA_AUTO_CREATE_SCHEMA", "").lower() == "true":
            warnings.append("CAIRA_AUTO_CREATE_SCHEMA bypasses Alembic migrations.")

    return {"environment": env, "ok": not warnings, "warnings": warnings}
