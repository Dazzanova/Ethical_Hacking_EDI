"""
Lightweight identity, roles, and per-action permissions.

Authentication (who the caller is) is delegated to the API-key gateway. This
module covers authorization (what the caller may do) and actor stamping so audit
events and feedback carry a named human or agent.
"""

from dataclasses import dataclass
from typing import Dict, FrozenSet, Optional
import os
import secrets

from fastapi import Header, Request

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

    @property
    def permissions(self) -> FrozenSet[str]:
        return ROLE_PERMISSIONS.get(self.role, frozenset())

    def can(self, permission: str) -> bool:
        return permission in self.permissions

    def as_dict(self) -> Dict[str, str]:
        return {"actor": self.name, "role": self.role}


class PermissionDenied(PermissionError):
    def __init__(self, actor: Actor, permission: str):
        super().__init__(
            f"Role '{actor.role}' is not permitted to perform '{permission}'"
        )
        self.actor = actor
        self.permission = permission


def get_actor(
    request: Request,
    x_actor: Optional[str] = Header(default=None),
    x_role: Optional[str] = Header(default=None),
) -> Actor:
    """Resolve the caller from the credential-bound role or headers.

    When ``CAIRA_ROLE_KEYS`` is configured, the role comes from the API key and
    ``X-Role`` is ignored. Without role keys, the header remains a development
    fallback, defaulting to a read-only analyst.
    """
    bound_role = getattr(request.state, "role", None)
    if bound_role in ROLE_PERMISSIONS:
        role = bound_role
        default_name = f"{role}@api-key"
    else:
        role = (x_role or DEFAULT_ROLE).strip().lower()
        if role not in ROLE_PERMISSIONS:
            role = DEFAULT_ROLE
        default_name = "anonymous"

    # X-Actor is untrusted when the role came from a credential. Until user
    # sessions exist, bound credentials are recorded by their role identity.
    name = default_name if bound_role in ROLE_PERMISSIONS else (x_actor or default_name).strip() or default_name
    return Actor(name=name, role=role)


def require_permission(actor: Actor, permission: str) -> None:
    if not actor.can(permission):
        raise PermissionDenied(actor, permission)
