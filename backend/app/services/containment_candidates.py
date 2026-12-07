"""Containment-candidate lifecycle.

A candidate is a *prospective* containment action for a severe endpoint
technique that the deterministic policy would otherwise only escalate. It is
created automatically, but nothing happens until a named tier-2 or admin actor
approves it. Approval is the explicit override that permits isolation below the
normal malicious-confidence threshold.
"""

import json
import os
from datetime import datetime, timezone
from typing import Dict, List, Optional
from uuid import uuid4

from sqlalchemy.orm import Session

from app.models.domain import (
    ActionExecution,
    AlertRecord,
    AssetRecord,
    ContainmentCandidate,
    DecisionRecord,
    InvestigationJob,
)
from app.services.action_policy import (
    execute_candidate_isolation,
    simulate_candidate_isolation,
)
from app.services.audit_appender import append_audit_record
from app.services.confidence_policy import get_policy

CANDIDATE_PENDING = "PENDING"
CANDIDATE_APPROVED = "APPROVED"
CANDIDATE_REJECTED = "REJECTED"
APPROVER_ROLES = {"tier2", "admin"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def serialize_candidate(candidate: ContainmentCandidate) -> Dict:
    try:
        techniques = json.loads(candidate.techniques or "[]")
    except (TypeError, ValueError):
        techniques = []
    return {
        "candidate_id": candidate.candidate_id,
        "alert_id": candidate.alert_id,
        "decision_id": candidate.decision_id,
        "status": candidate.status,
        "classification": candidate.classification,
        "confidence": candidate.confidence,
        "asset_criticality": candidate.asset_criticality,
        "techniques": techniques,
        "reason": candidate.reason,
        "is_evaluation": candidate.is_evaluation,
        "evaluation_run_id": candidate.evaluation_run_id,
        "requested_at": candidate.requested_at,
        "resolved_at": candidate.resolved_at,
        "resolved_by": candidate.resolved_by,
        "initiator_id": candidate.initiator_id,
        "initiator_role": candidate.initiator_role,
        "initiator_type": candidate.initiator_type,
        "resolution_note": candidate.resolution_note,
        "execution_id": candidate.execution_id,
    }


def _asset_criticality(db: Session, alert: AlertRecord) -> float:
    record = (
        db.query(AssetRecord)
        .filter(AssetRecord.user_or_asset == alert.target_asset)
        .first()
    )
    return float(record.criticality) if record else 0.5


def _existing_for_alert(
    db: Session, alert_id: str
) -> Optional[ContainmentCandidate]:
    return (
        db.query(ContainmentCandidate)
        .filter(ContainmentCandidate.alert_id == alert_id)
        .order_by(ContainmentCandidate.id.desc())
        .first()
    )


def maybe_create_candidate(
    db: Session,
    alert: AlertRecord,
    decision: DecisionRecord,
    techniques: List[str],
    asset_criticality: Optional[float] = None,
) -> Optional[ContainmentCandidate]:
    """Create a candidate when a severe technique ends in the UNCERTAIN band.

    Idempotent per alert: a repeated investigation returns the existing
    candidate rather than creating a second one.
    """
    policy = get_policy()
    if str(decision.classification).upper() != "UNCERTAIN":
        return None
    if not policy.is_high_severity(techniques):
        return None

    existing = _existing_for_alert(db, alert.alert_id)
    if existing is not None:
        return existing

    criticality = (
        float(asset_criticality)
        if asset_criticality is not None
        else _asset_criticality(db, alert)
    )
    candidate = ContainmentCandidate(
        candidate_id=f"CAND-{uuid4().hex[:10].upper()}",
        alert_id=alert.alert_id,
        decision_id=decision.id,
        status=CANDIDATE_PENDING,
        classification="UNCERTAIN",
        confidence=float(decision.confidence),
        asset_criticality=criticality,
        techniques=json.dumps(sorted({str(item).lower() for item in techniques})),
        reason=(
            "Severe endpoint technique in the uncertain band: "
            f"{', '.join(sorted({str(item).lower() for item in techniques}))}. "
            "Human approval required before containment."
        ),
        is_evaluation=bool(alert.is_evaluation),
        evaluation_run_id=alert.evaluation_run_id,
        requested_at=_now(),
    )
    if decision.investigation_job_id:
        job = db.query(InvestigationJob).filter(
            InvestigationJob.job_id == decision.investigation_job_id
        ).first()
        if job:
            candidate.initiator_id = job.requested_by
            candidate.initiator_role = job.requested_by_role
            candidate.initiator_type = job.requested_by_type
    db.add(candidate)
    db.flush()

    try:
        cited_evidence_ids = json.loads(decision.cited_evidence or "[]")
    except (TypeError, ValueError):
        cited_evidence_ids = []

    append_audit_record(
        db=db,
        alert_id=alert.alert_id,
        decision_id=decision.id,
        event_type="CONTAINMENT_CANDIDATE_CREATED",
        reasoning_step=candidate.reason,
        event_content=json.dumps(
            {
                "candidate_id": candidate.candidate_id,
                "confidence": candidate.confidence,
                "asset_criticality": candidate.asset_criticality,
                "techniques": json.loads(candidate.techniques),
                "initiator_id": candidate.initiator_id,
                "initiator_role": candidate.initiator_role,
                "initiator_type": candidate.initiator_type,
                "evidence_ids": cited_evidence_ids,
            },
            sort_keys=True,
        ),
        step_order=0,
    )
    db.commit()
    db.refresh(candidate)
    return candidate


def get_candidate(db: Session, candidate_id: str) -> Optional[ContainmentCandidate]:
    return (
        db.query(ContainmentCandidate)
        .filter(ContainmentCandidate.candidate_id == candidate_id)
        .first()
    )


def list_candidates(
    db: Session,
    status: str = CANDIDATE_PENDING,
    include_evaluation: bool = False,
    limit: int = 100,
) -> List[ContainmentCandidate]:
    query = db.query(ContainmentCandidate)
    if status:
        query = query.filter(ContainmentCandidate.status == status.upper())
    if not include_evaluation:
        query = query.filter(ContainmentCandidate.is_evaluation.is_(False))
    return (
        query.order_by(ContainmentCandidate.id.desc())
        .limit(max(1, min(limit, 200)))
        .all()
    )


def _require_approver(actor: str, role: str, identity_type: str = "operator") -> None:
    if str(role).lower() not in APPROVER_ROLES:
        raise PermissionError("Containment candidates require a tier-2 or admin actor.")
    if identity_type != "operator":
        raise PermissionError("Containment candidates require an individually authenticated operator.")
    if not str(actor or "").strip():
        raise PermissionError("Containment candidates require a stable authenticated operator identity.")


def _action_result(db: Session, execution_id: Optional[str]) -> Optional[Dict]:
    if not execution_id:
        return None
    execution = (
        db.query(ActionExecution)
        .filter(ActionExecution.execution_id == execution_id)
        .first()
    )
    if execution is None:
        return None
    return {
        "execution_id": execution.execution_id,
        "idempotency_key": execution.idempotency_key,
        "alert_id": execution.alert_id,
        "action": execution.action,
        "mode": execution.mode,
        "status": execution.status,
        "blast_radius": execution.blast_radius,
        "reversible": execution.reversible,
        "target": execution.target,
        "adapter": execution.adapter,
        "adapter_reference": execution.adapter_reference,
        "error": execution.error,
        "approved_by": execution.approved_by,
        "approved_by_role": execution.approved_by_role,
        "executed_by": execution.executed_by,
        "executed_by_role": execution.executed_by_role,
    }


def approve_candidate(
    db: Session,
    candidate_id: str,
    actor: str,
    role: str,
    idempotency_key: Optional[str] = None,
    operator_id: Optional[str] = None,
    identity_type: str = "operator",
    require_initiator: bool = False,
) -> Dict:
    """Approve a candidate and route it through the containment gate.

    Real execution is used only when the actor is an admin *and* real actions
    are enabled. Otherwise the approval runs the simulation path, so a tier-2
    approval is always safe by default.
    """
    authenticated_id = operator_id or actor
    _require_approver(authenticated_id, role, identity_type)
    candidate = get_candidate(db, candidate_id)
    if candidate is None:
        raise ValueError("Containment candidate not found")

    if candidate.status == CANDIDATE_APPROVED:
        return {
            "candidate": serialize_candidate(candidate),
            "action": _action_result(db, candidate.execution_id),
            "duplicate": True,
        }
    if candidate.status != CANDIDATE_PENDING:
        raise ValueError(
            f"Containment candidate is {candidate.status}; only PENDING can be approved."
        )
    if require_initiator and not candidate.initiator_id:
        raise PermissionError("Candidate has no recorded initiator; approval is blocked until provenance is restored.")
    if candidate.initiator_id and candidate.initiator_id == authenticated_id:
        raise PermissionError("An operator cannot approve their own containment candidate.")

    key = idempotency_key or f"candidate:{candidate.candidate_id}:action"
    real_actions = os.getenv("CAIRA_ALLOW_REAL_ACTIONS", "false").lower() == "true"
    if real_actions and str(role).lower() == "admin":
        action = execute_candidate_isolation(
            db,
            alert_id=candidate.alert_id,
            confidence=candidate.confidence,
            idempotency_key=key,
            asset_criticality=candidate.asset_criticality,
            approved_by=authenticated_id,
            initiated_by=candidate.initiator_id,
            approved_by_role=role,
            executed_by=authenticated_id,
            executed_by_role=role,
        )
    else:
        action = simulate_candidate_isolation(
            db,
            alert_id=candidate.alert_id,
            confidence=candidate.confidence,
            idempotency_key=key,
            asset_criticality=candidate.asset_criticality,
            approved_by=authenticated_id,
            initiated_by=candidate.initiator_id,
            approved_by_role=role,
            executed_by=authenticated_id,
            executed_by_role=role,
        )

    if not action.get("authorized"):
        raise ValueError(action.get("reason") or "Containment action was not authorized")

    candidate.status = CANDIDATE_APPROVED
    candidate.resolved_at = _now()
    candidate.resolved_by = authenticated_id
    candidate.execution_id = action["execution_id"]

    decision = db.query(DecisionRecord).filter(
        DecisionRecord.id == candidate.decision_id
    ).first()
    try:
        cited_evidence_ids = json.loads(decision.cited_evidence or "[]") if decision else []
    except (TypeError, ValueError):
        cited_evidence_ids = []

    append_audit_record(
        db=db,
        alert_id=candidate.alert_id,
        decision_id=candidate.decision_id,
        event_type="CONTAINMENT_CANDIDATE_APPROVED",
        reasoning_step=(
            f"{actor} approved containment candidate {candidate.candidate_id}; "
            f"action {action['status']} via {action.get('mode', 'SIMULATE')}."
        ),
        event_content=json.dumps(
            {
                "candidate_id": candidate.candidate_id,
                "approved_by": authenticated_id,
                "approver_name": actor,
                "approver_role": role,
                "initiator_id": candidate.initiator_id,
                "target": action.get("target"),
                "evidence": json.loads(candidate.techniques or "[]"),
                "evidence_ids": cited_evidence_ids,
                "confidence": candidate.confidence,
                "blast_radius": action.get("blast_radius"),
                "execution_id": action["execution_id"],
                "action_status": action["status"],
                "action_mode": action.get("mode"),
                "override_threshold": action.get("required_confidence"),
            },
            sort_keys=True,
        ),
        step_order=0,
    )
    db.commit()
    db.refresh(candidate)

    return {
        "candidate": serialize_candidate(candidate),
        "action": action,
        "duplicate": bool(action.get("duplicate", False)),
    }


def reject_candidate(
    db: Session,
    candidate_id: str,
    actor: str,
    role: str,
    note: Optional[str] = None,
    operator_id: Optional[str] = None,
    identity_type: str = "operator",
) -> Dict:
    authenticated_id = operator_id or actor
    _require_approver(authenticated_id, role, identity_type)
    candidate = get_candidate(db, candidate_id)
    if candidate is None:
        raise ValueError("Containment candidate not found")
    if candidate.status != CANDIDATE_PENDING:
        raise ValueError(
            f"Containment candidate is {candidate.status}; only PENDING can be rejected."
        )

    candidate.status = CANDIDATE_REJECTED
    candidate.resolved_at = _now()
    candidate.resolved_by = authenticated_id
    candidate.resolution_note = note

    append_audit_record(
        db=db,
        alert_id=candidate.alert_id,
        decision_id=candidate.decision_id,
        event_type="CONTAINMENT_CANDIDATE_REJECTED",
        reasoning_step=(
            f"{actor} rejected containment candidate {candidate.candidate_id}."
        ),
        event_content=json.dumps(
            {
                "candidate_id": candidate.candidate_id,
                "rejected_by": authenticated_id,
                "operator_name": actor,
                "role": role,
                "note": note,
            },
            sort_keys=True,
        ),
        step_order=0,
    )
    db.commit()
    db.refresh(candidate)
    return serialize_candidate(candidate)
