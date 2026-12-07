"""Identity verification, role permissions, and audit actor attribution.

Human identities arrive as short-lived signed assertions from the trusted Next.js
OIDC BFF. Service identities use configured role-bound API keys. Caller-supplied
actor and role headers are never identity sources.
"""

from dataclasses import dataclass
from typing import Dict, FrozenSet, Optional
import base64
import hashlib
import hmac
import json
import os
import secrets
import time

from fastapi import Request

ROLE_PERMISSIONS: Dict[str, FrozenSet[str]] = {
    "analyst": frozenset(
        {
            "investigation:run",
            "feedback:claim",
            "action:simulate",
            "incident:escalate",
            "candidate:list",
        }
    ),
    "tier2": frozenset(
        {
            "investigation:run",
            "feedback:claim",
            "feedback:resolve",
            "action:simulate",
            "incident:escalate",
            "policy:preview",
            "candidate:list",
            "candidate:approve",
            "candidate:reject",
        }
    ),
    "admin": frozenset(
        {
            "investigation:run",
            "feedback:claim",
            "feedback:resolve",
            "action:simulate",
            "action:execute",
            "incident:escalate",
            "policy:preview",
            "policy:apply",
            "scenario:create",
            "scenario:generate",
            "candidate:list",
            "candidate:approve",
            "candidate:reject",
        }
    ),
    # Internal agent work is allowed to investigate and simulate, never execute.
    "agent": frozenset({"investigation:run", "action:simulate"}),
}

DEFAULT_ROLE = "analyst"
ROLE_KEYS_ENV = "CAIRA_ROLE_KEYS"


def parse_role_keys(raw: str) -> Dict[str, str]:
    """Parse ``role=key,role=key`` into a key -> role mapping.

    Unknown roles and malformed entries are ignored. Keys are treated as opaque
    and never logged.
    """
    mapping: Dict[str, str] = {}
    for entry in (raw or "").split(","):
        entry = entry.strip()
        if not entry or "=" not in entry:
            continue
        role, key = entry.split("=", 1)
        role = role.strip().lower()
        key = key.strip()
        if role in ROLE_PERMISSIONS and key:
            mapping[key] = role
    return mapping


def role_key_map() -> Dict[str, str]:
    return parse_role_keys(os.getenv(ROLE_KEYS_ENV, ""))


def role_binding_enabled() -> bool:
    return bool(role_key_map())


def resolve_role_for_key(provided: Optional[str]) -> Optional[str]:
    """Return the role bound to a presented key, or None."""
    if not provided:
        return None
    for key, role in role_key_map().items():
        if secrets.compare_digest(provided, key):
            return role
    return None


@dataclass(frozen=True)
class Actor:
    name: str
    role: str
    operator_id: str = "anonymous"
    identity_type: str = "service"
    assertion_jti: Optional[str] = None
    session_id_hash: Optional[str] = None

    @property
    def permissions(self) -> FrozenSet[str]:
        return ROLE_PERMISSIONS.get(self.role, frozenset())

    def can(self, permission: str) -> bool:
        return permission in self.permissions

    def as_dict(self) -> Dict[str, str]:
        return {
            "actor": self.name,
            "operator_id": self.operator_id,
            "role": self.role,
            "identity_type": self.identity_type,
        }


class PermissionDenied(PermissionError):
    def __init__(self, actor: Actor, permission: str):
        super().__init__(
            f"Role '{actor.role}' is not permitted to perform '{permission}'"
        )
        self.actor = actor
        self.permission = permission


def _b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def verify_operator_assertion(token: str, now: Optional[int] = None) -> Actor:
    """Verify a short-lived assertion minted only by the trusted Next.js BFF."""
    secret = os.getenv("CAIRA_OPERATOR_ASSERTION_SECRET", "")
    if len(secret.encode()) < 32:
        raise ValueError("Operator assertion verification is not configured")
    try:
        header_part, payload_part, signature_part = token.split(".")
        header = json.loads(_b64url_decode(header_part))
        claims = json.loads(_b64url_decode(payload_part))
        supplied = _b64url_decode(signature_part)
    except Exception as exc:
        raise ValueError("Malformed operator assertion") from exc
    if header != {"alg": "HS256", "typ": "JWT"}:
        raise ValueError("Unsupported operator assertion algorithm")
    expected = hmac.new(
        secret.encode(), f"{header_part}.{payload_part}".encode(), hashlib.sha256
    ).digest()
    if not hmac.compare_digest(supplied, expected):
        raise ValueError("Invalid operator assertion signature")

    current = int(time.time()) if now is None else int(now)
    issuer = os.getenv("CAIRA_OPERATOR_ASSERTION_ISSUER", "caira-web-bff")
    audience = os.getenv("CAIRA_OPERATOR_ASSERTION_AUDIENCE", "caira-api")
    try:
        issued_at = claims["iat"]
        expires_at = claims["exp"]
        subject = claims["sub"]
        role = claims["role"]
        jti = claims["jti"]
        session_id_hash = claims.get("sid")
    except (KeyError, TypeError) as exc:
        raise ValueError("Required operator assertion claims are missing") from exc
    if (
        isinstance(issued_at, bool) or not isinstance(issued_at, int)
        or isinstance(expires_at, bool) or not isinstance(expires_at, int)
        or not isinstance(subject, str) or not isinstance(role, str)
        or not isinstance(jti, str)
        or (session_id_hash is not None and not isinstance(session_id_hash, str))
    ):
        raise ValueError("Operator assertion claims have invalid types")
    if claims.get("iss") != issuer or claims.get("aud") != audience:
        raise ValueError("Operator assertion issuer or audience mismatch")
    not_before = claims.get("nbf", issued_at)
    if isinstance(not_before, bool) or not isinstance(not_before, int) or not_before > current:
        raise ValueError("Operator assertion is not yet valid")
    if expires_at <= current or issued_at > current + 10 or expires_at <= issued_at or expires_at - issued_at > 90:
        raise ValueError("Operator assertion is expired or outside its lifetime")
    if not subject or not jti or len(jti) > 128 or role not in {"analyst", "tier2", "admin"}:
        raise ValueError("Operator assertion identity, role, or jti is invalid")
    if session_id_hash is not None and (
        len(session_id_hash) != 64
        or any(character not in "0123456789abcdef" for character in session_id_hash)
    ):
        raise ValueError("Operator assertion session binding is invalid")
    if claims.get("operator_id") != subject:
        raise ValueError("Operator assertion subject mismatch")
    display_name = str(claims.get("name") or subject)[:200]
    return Actor(
        name=display_name, operator_id=subject, role=role, identity_type="operator",
        assertion_jti=jti, session_id_hash=session_id_hash,
    )


def get_actor(request: Request) -> Actor:
    """Return only the actor attached by authenticated middleware.

    Caller-supplied identity and role headers are intentionally not accepted.
    """
    actor = getattr(request.state, "actor", None)
    if isinstance(actor, Actor):
        return actor
    role = getattr(request.state, "role", DEFAULT_ROLE)
    role = role if role in ROLE_PERMISSIONS else DEFAULT_ROLE
    return Actor(
        name=f"{role}@service-key" if role != DEFAULT_ROLE else "local-analyst",
        operator_id=f"service:{role}" if role != DEFAULT_ROLE else "local:analyst",
        role=role,
        identity_type="service" if role != DEFAULT_ROLE else "local",
    )


def require_permission(actor: Actor, permission: str) -> None:
    if not actor.can(permission):
        raise PermissionDenied(actor, permission)
