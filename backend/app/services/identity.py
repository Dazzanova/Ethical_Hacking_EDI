"""
Lightweight identity, roles, and per-action permissions.

Authentication (who the caller is) is delegated to the API-key gateway. This
module covers authorization (what the caller may do) and actor stamping so audit
events and feedback carry a named human or agent.
"""

from dataclasses import dataclass
from typing import Dict, FrozenSet, Optional

from fastapi import Header

ROLE_PERMISSIONS: Dict[str, FrozenSet[str]] = {
    "analyst": frozenset(
        {
            "investigation:run",
            "feedback:claim",
            "action:simulate",
        }
    ),
    "tier2": frozenset(
        {
            "investigation:run",
            "feedback:claim",
            "feedback:resolve",
            "action:simulate",
            "policy:preview",
        }
    ),
    "admin": frozenset(
        {
            "investigation:run",
            "feedback:claim",
            "feedback:resolve",
            "action:simulate",
            "action:execute",
            "policy:preview",
            "policy:apply",
            "scenario:create",
            "scenario:generate",
        }
    ),
    # Internal agent work is allowed to investigate and simulate, never execute.
    "agent": frozenset({"investigation:run", "action:simulate"}),
}

DEFAULT_ROLE = "analyst"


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
    x_actor: Optional[str] = Header(default=None),
    x_role: Optional[str] = Header(default=None),
) -> Actor:
    """Resolve the caller from headers, defaulting to a read-only analyst."""
    role = (x_role or DEFAULT_ROLE).strip().lower()
    if role not in ROLE_PERMISSIONS:
        role = DEFAULT_ROLE
    name = (x_actor or "anonymous").strip() or "anonymous"
    return Actor(name=name, role=role)


def require_permission(actor: Actor, permission: str) -> None:
    if not actor.can(permission):
        raise PermissionDenied(actor, permission)
