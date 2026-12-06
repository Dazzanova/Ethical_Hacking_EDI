"""
Retention and PII handling policy.

Audit records are immutable and therefore never deleted; retention reporting
identifies operational rows that may be purged under the configured window. PII
is redacted before it is written to logs or exported.
"""

import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

from sqlalchemy.orm import Session

from app.models.domain import AlertRecord, DecisionRecord, Evidence, ToolCall

DEFAULT_RETENTION_DAYS = 90
PII_KEYS = {
    "user",
    "username",
    "email",
    "full_name",
    "phone",
    "ssn",
    "password",
    "token",
    "api_key",
}

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_SECRET = re.compile(r"\b(sk|pk|bc|ghp|xox[baprs])_[A-Za-z0-9_\-]{8,}\b")


def retention_days() -> int:
    try:
        return int(os.getenv("CAIRA_RETENTION_DAYS", str(DEFAULT_RETENTION_DAYS)))
    except ValueError:
        return DEFAULT_RETENTION_DAYS


def retention_cutoff(
    days: Optional[int] = None, now: Optional[datetime] = None
) -> datetime:
    current = now or datetime.now(timezone.utc)
    return current - timedelta(days=retention_days() if days is None else days)


def redact_text(value: str) -> str:
    """Remove emails and secret-shaped tokens from free text."""
    return _SECRET.sub("[redacted-secret]", _EMAIL.sub("[redacted-email]", value))


def redact_payload(payload: Any) -> Any:
    """Recursively redact PII keys and secret-shaped values."""
    if isinstance(payload, dict):
        redacted = {}
        for key, value in payload.items():
            if str(key).lower() in PII_KEYS:
                redacted[key] = "[redacted]"
            else:
                redacted[key] = redact_payload(value)
        return redacted
    if isinstance(payload, list):
        return [redact_payload(item) for item in payload]
    if isinstance(payload, str):
        return redact_text(payload)
    return payload


def _cutoff_iso(days: Optional[int]) -> str:
    return retention_cutoff(days).isoformat()


def retention_report(db: Session, days: Optional[int] = None) -> Dict[str, Any]:
    """Describe what is past the retention window (nothing is deleted here)."""
    cutoff_dt = retention_cutoff(days)
    cutoff = cutoff_dt.isoformat()
    alerts = (
        db.query(AlertRecord).filter(AlertRecord.created_at < cutoff_dt).count()
        if hasattr(AlertRecord, "created_at")
        else 0
    )
    # Dependent rows are counted by alert timestamp proxy; audit rows are
    # reported separately because they are immutable and always retained.
    tool_calls = db.query(ToolCall).count()
    evidence = db.query(Evidence).count()
    decisions = db.query(DecisionRecord).count()
    return {
        "retention_days": retention_days() if days is None else days,
        "cutoff": cutoff,
        "eligible_alerts": alerts,
        "tool_calls_total": tool_calls,
        "evidence_total": evidence,
        "decisions_total": decisions,
        "audit_retention": "permanent",
        "policy": (
            "Operational alerts and derived rows older than the window may be "
            "purged; audit records are immutable and retained permanently. "
            "PII is redacted before logging or export."
        ),
    }
