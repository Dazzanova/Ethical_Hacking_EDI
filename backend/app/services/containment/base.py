"""Containment adapter contract shared by dry-run and webhook implementations."""

from dataclasses import dataclass
from typing import Optional, Protocol


@dataclass(frozen=True)
class ActionContext:
    execution_id: str
    idempotency_key: str
    alert_id: str
    action: str
    target: str
    confidence: float
    approved_by: Optional[str] = None

    def as_payload(self) -> dict:
        return {
            "execution_id": self.execution_id,
            "idempotency_key": self.idempotency_key,
            "alert_id": self.alert_id,
            "action": self.action,
            "target": self.target,
            "confidence": self.confidence,
            "approved_by": self.approved_by,
        }


@dataclass(frozen=True)
class AdapterResult:
    ok: bool
    reference: Optional[str] = None
    detail: Optional[str] = None
    status_code: Optional[int] = None


class ContainmentAdapter(Protocol):
    name: str

    def execute(self, context: ActionContext) -> AdapterResult: ...
