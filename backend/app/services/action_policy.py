"""
Gated action policy.

Actions are not status flips. Each action declares the confidence it needs,
whether it requires human approval, whether it is reversible, and how its blast
radius scales with asset criticality. Simulation and execution are separate
entrypoints, and every request carries an idempotency key so retries cannot
double-act.
"""

import os
from dataclasses import dataclass
from typing import Dict, Optional
from uuid import uuid4

from sqlalchemy.orm import Session

from app.models.domain import ActionExecution, AlertRecord


@dataclass(frozen=True)
class ActionSpec:
    name: str
    required_confidence: float
    approval_always: bool
    approval_when_critical: bool
    reversible: bool
    base_blast_radius: str


ACTION_CATALOG: Dict[str, ActionSpec] = {
    "MONITOR": ActionSpec("MONITOR", 0.0, False, False, True, "Low"),
    "ESCALATE": ActionSpec("ESCALATE", 0.40, False, False, True, "Low"),
    "BLOCK_IP": ActionSpec("BLOCK_IP", 0.75, False, False, True, "Medium"),
    "ISOLATE_HOST": ActionSpec("ISOLATE_HOST", 0.75, False, True, True, "Medium"),
    "DISABLE_USER": ActionSpec("DISABLE_USER", 0.85, True, True, True, "High"),
}


def _blast_radius(spec: ActionSpec, asset_criticality: float) -> str:
    if asset_criticality >= 0.8 and spec.base_blast_radius == "Medium":
        return "High"
    if asset_criticality >= 0.8 and spec.base_blast_radius == "Low":
        return "Medium"
    return spec.base_blast_radius


def evaluate_action(
    action: str,
    confidence: float,
    asset_criticality: float = 0.5,
    approved_by: Optional[str] = None,
) -> Dict:
    action = str(action).upper()
    spec = ACTION_CATALOG.get(action)
    if spec is None:
        raise ValueError(f"Unknown action '{action}'")

    approval_required = spec.approval_always or (
        spec.approval_when_critical and asset_criticality >= 0.8
    )
    authorized = True
    reason = "Action authorized."
    if confidence < spec.required_confidence:
        authorized = False
        reason = (
            f"Confidence {confidence:.2f} is below the {spec.required_confidence:.2f} "
            f"required for {action}."
        )
    elif approval_required and not approved_by:
        authorized = False
        reason = f"{action} requires analyst approval at this asset criticality."

    return {
        "action": action,
        "authorized": authorized,
        "reason": reason,
        "required_confidence": spec.required_confidence,
        "approval_required": approval_required,
        "approved_by": approved_by,
        "reversible": spec.reversible,
        "blast_radius": _blast_radius(spec, asset_criticality),
    }


def _existing(db: Session, idempotency_key: str) -> Optional[ActionExecution]:
    return (
        db.query(ActionExecution)
        .filter(ActionExecution.idempotency_key == idempotency_key)
        .first()
    )


def _record(
    db: Session,
    alert_id: str,
    action: str,
    mode: str,
    status: str,
    evaluation: Dict,
    idempotency_key: str,
    approved_by: Optional[str],
) -> ActionExecution:
    execution = ActionExecution(
        execution_id=f"ACT-{uuid4().hex[:10].upper()}",
        idempotency_key=idempotency_key,
        alert_id=alert_id,
        action=action,
        mode=mode,
        status=status,
        blast_radius=evaluation["blast_radius"],
        reversible=evaluation["reversible"],
        approved_by=approved_by,
    )
    db.add(execution)
    db.commit()
    db.refresh(execution)
    return execution


def _result(execution: ActionExecution, duplicate: bool = False) -> Dict:
    return {
        "execution_id": execution.execution_id,
        "idempotency_key": execution.idempotency_key,
        "alert_id": execution.alert_id,
        "action": execution.action,
        "mode": execution.mode,
        "status": execution.status,
        "blast_radius": execution.blast_radius,
        "reversible": execution.reversible,
        "approved_by": execution.approved_by,
        "duplicate": duplicate,
    }


def simulate_decision_action(
    db: Session,
    alert_id: str,
    action: str,
    confidence: float,
    idempotency_key: str,
    asset_criticality: float = 0.5,
    approved_by: Optional[str] = None,
) -> Dict:
    """Simulate an action using the decision's real confidence for the gate."""
    existing = _existing(db, idempotency_key)
    if existing:
        return _result(existing, duplicate=True)

    evaluation = evaluate_action(action, confidence, asset_criticality, approved_by)
    status = "SIMULATED" if evaluation["authorized"] else "DENIED"
    execution = _record(
        db, alert_id, evaluation["action"], "SIMULATE", status,
        evaluation, idempotency_key, approved_by,
    )

    if evaluation["authorized"] and evaluation["action"] == "ISOLATE_HOST":
        alert = db.query(AlertRecord).filter(AlertRecord.alert_id == alert_id).first()
        if alert:
            alert.status = "CONTAINED (SIMULATED)"
            db.commit()

    result = _result(execution)
    result.update(evaluation)
    return result


def execute_action(
    db: Session,
    alert_id: str,
    action: str,
    confidence: float,
    idempotency_key: str,
    asset_criticality: float = 0.5,
    approved_by: Optional[str] = None,
) -> Dict:
    if os.getenv("CAIRA_ALLOW_REAL_ACTIONS", "false").lower() != "true":
        raise ValueError(
            "Real action execution is disabled. Set CAIRA_ALLOW_REAL_ACTIONS=true "
            "only in a controlled environment, or use the simulate endpoint."
        )

    existing = _existing(db, idempotency_key)
    if existing:
        return _result(existing, duplicate=True)

    evaluation = evaluate_action(action, confidence, asset_criticality, approved_by)
    if not evaluation["authorized"]:
        execution = _record(
            db, alert_id, evaluation["action"], "EXECUTE", "DENIED",
            evaluation, idempotency_key, approved_by,
        )
        result = _result(execution)
        result.update(evaluation)
        return result

    execution = _record(
        db, alert_id, evaluation["action"], "EXECUTE", "EXECUTED",
        evaluation, idempotency_key, approved_by,
    )
    result = _result(execution)
    result.update(evaluation)
    return result
