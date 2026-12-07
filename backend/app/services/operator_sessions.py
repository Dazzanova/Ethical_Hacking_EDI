"""Persistent OIDC operator session and assertion replay state."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models.domain import (
    ConsumedOperatorAssertion,
    OperatorIdentity,
    OperatorSession,
)

ALLOWED_ROLES = {"analyst", "tier2", "admin"}


def utcnow() -> datetime:
    # Use UTC-naive datetimes consistently for SQLite and PostgreSQL round trips.
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _commit(db: Session) -> None:
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise


def _seconds(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        value = default
    return max(minimum, min(value, maximum))


def session_lifetimes() -> tuple[int, int]:
    return (
        _seconds("CAIRA_SESSION_ABSOLUTE_TTL_SECONDS", 8 * 60 * 60, 300, 7 * 24 * 60 * 60),
        _seconds("CAIRA_SESSION_IDLE_TTL_SECONDS", 15 * 60, 60, 24 * 60 * 60),
    )


def public_session(row: OperatorSession) -> dict:
    return {
        "sub": row.operator_id,
        "role": row.role,
        "name": row.name,
        "iss": row.issuer,
        "exp": int(row.absolute_expires_at.replace(tzinfo=timezone.utc).timestamp()),
        "created_at": row.created_at.replace(tzinfo=timezone.utc).isoformat(),
        "last_activity_at": row.last_activity_at.replace(tzinfo=timezone.utc).isoformat(),
        "idle_expires_at": row.idle_expires_at.replace(tzinfo=timezone.utc).isoformat(),
    }


def create_session(
    db: Session,
    *,
    session_token: str,
    csrf_token: str,
    issuer: str,
    subject: str,
    role: str,
    name: str,
) -> dict:
    if role not in ALLOWED_ROLES or not all((session_token, csrf_token, issuer, subject)):
        raise ValueError("Invalid operator session claims")
    operator_id = f"{issuer}|{subject}"
    now = utcnow()
    absolute_seconds, idle_seconds = session_lifetimes()
    operator = db.query(OperatorIdentity).filter_by(operator_id=operator_id).with_for_update().first()
    if operator is None:
        operator = OperatorIdentity(
            operator_id=operator_id, issuer=issuer, subject=subject, role=role,
            active=True, updated_at=now, updated_by="oidc-login",
        )
        db.add(operator)
        try:
            db.flush()
        except IntegrityError:
            # Concurrent first logins may race to create the same stable identity.
            db.rollback()
            operator = db.query(OperatorIdentity).filter_by(operator_id=operator_id).with_for_update().first()
            if operator is None:
                raise
    if not operator.active:
        raise PermissionError("This operator account has been deprovisioned")
    if operator.role != role:
        # A newly authenticated trusted claim supersedes every older role session.
        db.query(OperatorSession).filter(
            OperatorSession.operator_id == operator_id,
            OperatorSession.revoked_at.is_(None),
        ).update({
            OperatorSession.revoked_at: now,
            OperatorSession.revoked_by: "oidc-role-change",
            OperatorSession.revoke_reason: "trusted role claim changed",
        }, synchronize_session=False)
        operator.role = role
        operator.updated_at = now
        operator.updated_by = "oidc-login"

    row = OperatorSession(
        session_id_hash=_hash(session_token),
        operator_id=operator_id,
        issuer=issuer,
        role=role,
        name=(name or subject)[:200],
        csrf_hash=_hash(csrf_token),
        created_at=now,
        last_activity_at=now,
        absolute_expires_at=now + timedelta(seconds=absolute_seconds),
        idle_expires_at=now + timedelta(seconds=min(idle_seconds, absolute_seconds)),
    )
    db.add(row)
    _commit(db)
    db.refresh(row)
    return public_session(row)


def validate_session(db: Session, *, session_token: str, csrf_token: str) -> dict | None:
    if not session_token or not csrf_token:
        return None
    now = utcnow()
    row = db.query(OperatorSession).filter_by(session_id_hash=_hash(session_token)).with_for_update().first()
    if row is None or row.revoked_at is not None:
        return None
    identity = db.query(OperatorIdentity).filter_by(operator_id=row.operator_id).first()
    if (
        identity is None or not identity.active or identity.role != row.role
        or not hmac.compare_digest(_hash(csrf_token), row.csrf_hash)
        or now >= row.absolute_expires_at or now >= row.idle_expires_at
    ):
        if (
            now >= row.absolute_expires_at or now >= row.idle_expires_at
            or not identity or not identity.active or (identity and identity.role != row.role)
        ):
            row.revoked_at = now
            row.revoked_by = "system"
            row.revoke_reason = "expired or operator authorization changed"
        _commit(db)
        return None
    _, idle_seconds = session_lifetimes()
    row.last_activity_at = now
    row.idle_expires_at = min(
        row.absolute_expires_at,
        now + timedelta(seconds=idle_seconds),
    )
    _commit(db)
    db.refresh(row)
    return public_session(row)


def revoke_session(
    db: Session, session_token: str, *, revoked_by: str, reason: str,
    csrf_token: str | None = None,
) -> bool:
    if not session_token:
        return False
    row = db.query(OperatorSession).filter_by(session_id_hash=_hash(session_token)).first()
    if row is None or row.revoked_at is not None:
        return False
    if csrf_token is not None and not hmac.compare_digest(_hash(csrf_token), row.csrf_hash):
        return False
    row.revoked_at = utcnow()
    row.revoked_by = revoked_by[:255]
    row.revoke_reason = reason[:255]
    _commit(db)
    return True


def revoke_operator_sessions(db: Session, operator_id: str, *, revoked_by: str, reason: str) -> int:
    now = utcnow()
    count = db.query(OperatorSession).filter(
        OperatorSession.operator_id == operator_id,
        OperatorSession.revoked_at.is_(None),
    ).update({
        OperatorSession.revoked_at: now,
        OperatorSession.revoked_by: revoked_by[:255],
        OperatorSession.revoke_reason: reason[:255],
    }, synchronize_session=False)
    _commit(db)
    return count


def update_operator(
    db: Session,
    *,
    operator_id: str,
    updated_by: str,
    role: str | None = None,
    active: bool | None = None,
) -> dict:
    operator = db.query(OperatorIdentity).filter_by(operator_id=operator_id).with_for_update().first()
    if operator is None:
        raise LookupError("Operator identity not found")
    if role is not None and role not in ALLOWED_ROLES:
        raise ValueError("Role must be analyst, tier2, or admin")
    changed = (role is not None and role != operator.role) or (active is not None and active != operator.active)
    now = utcnow()
    if role is not None:
        operator.role = role
    if active is not None:
        operator.active = active
    operator.updated_at = now
    operator.updated_by = updated_by[:255]
    if changed:
        db.query(OperatorSession).filter(
            OperatorSession.operator_id == operator_id,
            OperatorSession.revoked_at.is_(None),
        ).update({
            OperatorSession.revoked_at: now,
            OperatorSession.revoked_by: updated_by[:255],
            OperatorSession.revoke_reason: "operator authorization changed",
        }, synchronize_session=False)
    _commit(db)
    return {"operator_id": operator.operator_id, "role": operator.role, "active": operator.active}


def consume_assertion_jti(
    jti: str,
    expires_at: int,
    db_session: Session | None = None,
    *,
    session_id_hash: str | None = None,
    operator_id: str | None = None,
    role: str | None = None,
) -> bool:
    """Consume a JTI once and, for BFF assertions, lock/check its live session."""
    owns_session = db_session is None
    db = db_session or SessionLocal()
    try:
        now = utcnow()
        if session_id_hash is not None:
            # Use the same lock order as login/admin role changes: identity, then session.
            identity = (
                db.query(OperatorIdentity)
                .filter_by(operator_id=operator_id)
                .with_for_update()
                .first()
            )
            if identity is None or not identity.active or identity.role != role:
                db.rollback()
                return False
            active_session = (
                db.query(OperatorSession)
                .filter(
                    OperatorSession.session_id_hash == session_id_hash,
                    OperatorSession.operator_id == operator_id,
                    OperatorSession.role == role,
                    OperatorSession.revoked_at.is_(None),
                    OperatorSession.absolute_expires_at > now,
                    OperatorSession.idle_expires_at > now,
                )
                .with_for_update()
                .first()
            )
            if active_session is None:
                db.rollback()
                return False
        db.query(ConsumedOperatorAssertion).filter(
            ConsumedOperatorAssertion.expires_at < now
        ).delete(synchronize_session=False)
        db.add(ConsumedOperatorAssertion(
            jti_hash=_hash(jti),
            expires_at=datetime.fromtimestamp(expires_at, tz=timezone.utc).replace(tzinfo=None),
        ))
        db.commit()
        return True
    except IntegrityError:
        db.rollback()
        return False
    except Exception:
        db.rollback()
        raise
    finally:
        if owns_session:
            db.close()
