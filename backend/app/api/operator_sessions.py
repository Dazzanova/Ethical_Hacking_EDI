"""Private BFF endpoints for persistent operator-session lifecycle."""

import hmac
import os

from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.services.operator_sessions import create_session, revoke_session, validate_session

router = APIRouter(prefix="/internal/auth", tags=["internal-auth"])


def require_registry_key(value: str | None = Header(default=None, alias="X-Session-Registry-Key")) -> None:
    expected = os.getenv("CAIRA_SESSION_REGISTRY_SECRET", "")
    if len(expected.encode()) < 32 or not value or not hmac.compare_digest(value, expected):
        raise HTTPException(status_code=401, detail="Invalid session registry credentials")


@router.post("/sessions", dependencies=[Depends(require_registry_key)])
def register_session(payload: dict, db: Session = Depends(get_db)):
    configured_issuer = os.getenv("CAIRA_TRUSTED_OIDC_ISSUER", "").strip()
    issuer = str(payload.get("issuer", "")).strip()
    if configured_issuer and issuer != configured_issuer:
        raise HTTPException(status_code=403, detail="OIDC issuer is not trusted")
    try:
        session = create_session(
            db,
            session_token=str(payload.get("session_token", "")),
            csrf_token=str(payload.get("csrf_token", "")),
            issuer=issuer,
            subject=str(payload.get("subject", "")),
            role=str(payload.get("role", "")),
            name=str(payload.get("name", "")),
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"session": session}


@router.post("/sessions/validate", dependencies=[Depends(require_registry_key)])
def session_status(payload: dict, db: Session = Depends(get_db)):
    session = validate_session(
        db,
        session_token=str(payload.get("session_token", "")),
        csrf_token=str(payload.get("csrf_token", "")),
    )
    if session is None:
        raise HTTPException(status_code=401, detail="Session is invalid, expired, revoked, or outdated")
    return {"session": session}


@router.post("/sessions/revoke", dependencies=[Depends(require_registry_key)])
def invalidate_session(payload: dict, db: Session = Depends(get_db)):
    revoked = revoke_session(
        db,
        str(payload.get("session_token", "")),
        revoked_by=str(payload.get("revoked_by", "operator-logout")),
        reason="operator logout",
        csrf_token=str(payload.get("csrf_token", "")),
    )
    return {"revoked": revoked}
