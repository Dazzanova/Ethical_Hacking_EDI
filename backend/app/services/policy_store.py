"""
Persistent confidence-policy versions.

Recalibration is only durable if a process restart cannot silently revert it.
Every applied policy is stored here, and startup re-installs the most recent
active version as the in-process override.
"""

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

from sqlalchemy.orm import Session

from app.models.domain import ConfidencePolicyVersion
from app.services.confidence_policy import (
    ConfidencePolicy,
    set_policy_override,
)


def _new_version() -> str:
    return (
        f"POLICY-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
        f"-{uuid4().hex[:4].upper()}"
    )


def _row_dict(row: ConfidencePolicyVersion) -> Dict[str, Any]:
    return {
        "version": row.version,
        "uncertain_threshold": row.uncertain_threshold,
        "malicious_threshold": row.malicious_threshold,
        "trust_weights": json.loads(row.trust_weights or "{}"),
        "samples": row.samples,
        "before_accuracy": row.before_accuracy,
        "after_accuracy": row.after_accuracy,
        "improvement": row.improvement,
        "applied": bool(row.applied),
        "created_by": row.created_by,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def save_policy_version(
    db: Session,
    policy: ConfidencePolicy,
    *,
    samples: int,
    before_accuracy: float,
    after_accuracy: float,
    improvement: float,
    applied: bool,
    actor: str = "system",
    version: Optional[str] = None,
) -> ConfidencePolicyVersion:
    """Persist a policy; applied versions deactivate all earlier ones."""
    if applied:
        db.query(ConfidencePolicyVersion).filter(
            ConfidencePolicyVersion.applied.is_(True)
        ).update({ConfidencePolicyVersion.applied: False})

    row = ConfidencePolicyVersion(
        version=version or _new_version(),
        uncertain_threshold=policy.uncertain_threshold,
        malicious_threshold=policy.malicious_threshold,
        trust_weights=json.dumps(policy.trust_weights),
        samples=samples,
        before_accuracy=before_accuracy,
        after_accuracy=after_accuracy,
        improvement=improvement,
        applied=applied,
        created_by=actor,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def list_policy_versions(db: Session, limit: int = 50) -> List[Dict[str, Any]]:
    rows = (
        db.query(ConfidencePolicyVersion)
        .order_by(ConfidencePolicyVersion.id.desc())
        .limit(limit)
        .all()
    )
    return [_row_dict(row) for row in rows]


def active_policy_version(db: Session) -> Optional[Dict[str, Any]]:
    row = (
        db.query(ConfidencePolicyVersion)
        .filter(ConfidencePolicyVersion.applied.is_(True))
        .order_by(ConfidencePolicyVersion.id.desc())
        .first()
    )
    return _row_dict(row) if row else None


def _to_policy(row: ConfidencePolicyVersion) -> ConfidencePolicy:
    return ConfidencePolicy(
        uncertain_threshold=row.uncertain_threshold,
        malicious_threshold=row.malicious_threshold,
        trust_weights=json.loads(row.trust_weights or "{}"),
    )


def load_active_policy(db: Session) -> Optional[ConfidencePolicy]:
    """Re-install the persisted active policy at process startup."""
    row = (
        db.query(ConfidencePolicyVersion)
        .filter(ConfidencePolicyVersion.applied.is_(True))
        .order_by(ConfidencePolicyVersion.id.desc())
        .first()
    )
    if row is None:
        return None
    policy = _to_policy(row)
    set_policy_override(policy)
    return policy


def activate_policy_version(
    db: Session, version: str, actor: str = "system"
) -> Dict[str, Any]:
    row = (
        db.query(ConfidencePolicyVersion)
        .filter(ConfidencePolicyVersion.version == version)
        .first()
    )
    if row is None:
        raise ValueError(f"Unknown policy version {version}")

    db.query(ConfidencePolicyVersion).filter(
        ConfidencePolicyVersion.applied.is_(True)
    ).update({ConfidencePolicyVersion.applied: False})
    row.applied = True
    db.commit()
    db.refresh(row)

    set_policy_override(_to_policy(row))
    return _row_dict(row)
