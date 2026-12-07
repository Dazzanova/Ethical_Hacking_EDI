import csv
import io
import json
import os
import logging
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.domain import (
    Alert, ToolCall, Evidence, Decision, AuditTrail, Scenario, Evaluation,
    AssetRecord, Incident, ActionExecution, OperatorIdentity,
)
from app.schemas.schemas import (
    AlertIngest, AlertResponse, ToolCallResponse, EvidenceResponse,
    DecisionResponse, AuditTrailResponse, ScenarioResponse, EvaluationResponse,
    InvestigationRequest, FeedbackClaim, FeedbackResolve, ActionRequest,
    CandidateDecisionRequest
)
from app.services.normalizer import normalize_alert
from app.services.trust_engine import assign_trust_tier
from app.services.confidence_engine import calculate_confidence
from app.services.decision_engine import evaluate_decision
from app.services.audit_engine import verify_audit_chain, create_audit_entry, GENESIS_HASH
from app.services.audit_appender import append_audit_record
from app.services.investigation_jobs import create_job, request_cancel, serialize_job

from app.services.evaluator import run_evaluation_harness
from app.services.calibration import build_calibration_report
from app.services.decision import thresholds as confidence_thresholds
from app.services.feedback import (
    claim_alert,
    list_feedback,
    recalibrate,
    resolve_alert,
    tier2_queue,
)
from app.services.tools import log_lookup, asset_criticality_lookup
from app.services.integrations.threat_intel_service import (
    lookup_threat_intel,
    threat_intel_health_snapshot,
)
from app.services.integrations.base import ThreatIntelStatus
from app.services.containment.registry import (
    ADAPTER_NAMES,
    configured_adapter_name,
)
from app.services.incidents import (
    correlate_alert,
    incident_alerts,
    list_incidents,
)
from app.services.action_policy import (
    execute_action,
    simulate_decision_action,
)
from app.services.containment_candidates import (
    approve_candidate,
    list_candidates,
    reject_candidate,
    serialize_candidate,
)
from app.services.identity import Actor, PermissionDenied, get_actor, require_permission
from app.services.operator_sessions import revoke_operator_sessions, update_operator
from app.services.observability import metrics
from app.services.policy_store import (
    activate_policy_version,
    active_policy_version,
    list_policy_versions,
    load_active_policy,
)
from app.services.privacy import redact_payload, retention_report
from app.services.scenario_generator import (
    generate_scenarios,
    persist_scenarios,
    scenario_manifest,
)

logger = logging.getLogger(__name__)

api_router = APIRouter(prefix="/api")


def _authorize(actor: Actor, permission: str) -> None:
    """Translate a role violation into an HTTP 403."""
    try:
        require_permission(actor, permission)
    except PermissionDenied as exc:
        raise HTTPException(status_code=403, detail=str(exc))


def _audit_operator_event(db: Session, alert_id: str, event_type: str, actor: Actor, details: dict) -> None:
    append_audit_record(
        db,
        alert_id,
        event_type,
        json.dumps({**actor.as_dict(), **details}, sort_keys=True, default=str),
        reasoning_step=f"{event_type.replace('_', ' ').lower()} recorded for authenticated operator.",
    )
    db.commit()

# --- ALERTS ENDPOINTS ---
@api_router.post("/alerts/ingest", response_model=AlertResponse, status_code=status.HTTP_201_CREATED)
def ingest_alert(payload: AlertIngest, db: Session = Depends(get_db)):
    """
    Ingests a raw or heterogeneous SOC alert payload, normalizes it, and saves it.
    """
    data = payload.model_dump()
    if payload.raw_payload:
        data.update(payload.raw_payload)
    
    norm = normalize_alert(data)
    
    # Check duplicate
    existing = db.query(Alert).filter(Alert.alert_id == norm["alert_id"]).first()
    if existing:
        return existing

    alert = Alert(**norm)
    db.add(alert)
    db.commit()
    db.refresh(alert)
    try:
        correlate_alert(db, alert)
    except Exception:
        logger.exception("Incident correlation failed for %s", alert.alert_id)
    return alert

@api_router.get("/alerts", response_model=List[AlertResponse])
def get_alerts(status_filter: Optional[str] = None, severity_filter: Optional[str] = None, db: Session = Depends(get_db)):
    """
    Retrieves all SOC alerts with optional status and severity filters.
    """
    query = db.query(Alert)
    if status_filter:
        query = query.filter(Alert.status == status_filter)
    if severity_filter:
        query = query.filter(Alert.severity == severity_filter)
    return query.order_by(Alert.id.desc()).all()

@api_router.get("/alerts/{alert_id_str}", response_model=AlertResponse)
def get_alert_detail(alert_id_str: str, db: Session = Depends(get_db)):
    """
    Retrieves full details for a specific alert.
    """
    alert = db.query(Alert).filter(Alert.alert_id == alert_id_str).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert

# --- INCIDENTS, CORRELATION, AND GATED ACTIONS ---
def _incident_dict(incident: Incident) -> dict:
    return {
        "incident_id": incident.incident_id,
        "title": incident.title,
        "entity_key": incident.entity_key,
        "severity": incident.severity,
        "status": incident.status,
        "first_seen": incident.first_seen,
        "last_seen": incident.last_seen,
        "alert_count": incident.alert_count,
    }


def _asset_criticality(db: Session, alert: Alert) -> float:
    record = (
        db.query(AssetRecord)
        .filter(AssetRecord.user_or_asset == alert.target_asset)
        .first()
    )
    return float(record.criticality) if record else 0.5


def _latest_confidence(db: Session, alert_id: str) -> float:
    decision = (
        db.query(Decision)
        .filter(Decision.alert_id == alert_id)
        .order_by(Decision.id.desc())
        .first()
    )
    return float(decision.confidence) if decision else 0.0


def _approved_by(actor: Actor, requested: Optional[str]) -> Optional[str]:
    if not requested:
        return None
    if actor.role not in {"tier2", "admin"}:
        raise HTTPException(status_code=403, detail="Only Tier-2 or admin may approve an action")
    return actor.operator_id


@api_router.get("/incidents")
def get_incidents(db: Session = Depends(get_db)):
    return [_incident_dict(incident) for incident in list_incidents(db)]


@api_router.get("/incidents/{incident_id}")
def get_incident_detail(incident_id: str, db: Session = Depends(get_db)):
    incident = (
        db.query(Incident).filter(Incident.incident_id == incident_id).first()
    )
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    detail = _incident_dict(incident)
    detail["alert_ids"] = incident_alerts(db, incident_id)
    return detail


@api_router.post("/incidents/{alert_id_str}/actions/simulate")
def simulate_incident_action(
    alert_id_str: str, payload: ActionRequest, db: Session = Depends(get_db), actor: Actor = Depends(get_actor)
):
    _authorize(actor, "action:simulate")
    alert = db.query(Alert).filter(Alert.alert_id == alert_id_str).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    try:
        result = simulate_decision_action(
            db,
            alert_id=alert_id_str,
            action=payload.action,
            confidence=_latest_confidence(db, alert_id_str),
            idempotency_key=payload.idempotency_key,
            asset_criticality=_asset_criticality(db, alert),
            approved_by=_approved_by(actor, payload.approved_by),
            initiated_by=actor.operator_id,
            approved_by_role=actor.role if payload.approved_by else None,
            executed_by=actor.operator_id,
            executed_by_role=actor.role,
        )
        append_audit_record(
            db,
            alert_id_str,
            "ACTION_SIMULATION_REQUESTED",
            json.dumps({**actor.as_dict(), **result}, sort_keys=True, default=str),
            reasoning_step="Gated action simulation evaluated and recorded.",
        )
        db.commit()
        result["safety_banner"] = "SIMULATION MODE — NO REAL INFRASTRUCTURE MODIFIED"
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@api_router.post("/incidents/{alert_id_str}/actions/execute")
def execute_incident_action(
    alert_id_str: str, payload: ActionRequest, db: Session = Depends(get_db), actor: Actor = Depends(get_actor)
):
    _authorize(actor, "action:execute")
    alert = db.query(Alert).filter(Alert.alert_id == alert_id_str).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    try:
        result = execute_action(
            db,
            alert_id=alert_id_str,
            action=payload.action,
            confidence=_latest_confidence(db, alert_id_str),
            idempotency_key=payload.idempotency_key,
            asset_criticality=_asset_criticality(db, alert),
            approved_by=_approved_by(actor, payload.approved_by),
            initiated_by=actor.operator_id,
            approved_by_role=actor.role if payload.approved_by else None,
            executed_by=actor.operator_id,
            executed_by_role=actor.role,
        )
        append_audit_record(
            db,
            alert_id_str,
            "ACTION_EXECUTION_REQUESTED",
            json.dumps({**actor.as_dict(), **result}, sort_keys=True, default=str),
            reasoning_step="Gated action execution evaluated and recorded.",
        )
        db.commit()
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def _candidate_dict(db: Session, candidate) -> dict:
    data = serialize_candidate(candidate)
    alert = db.query(Alert).filter(Alert.alert_id == candidate.alert_id).first()
    if alert is not None:
        data.update(
            {
                "alert_type": alert.type,
                "severity": alert.severity,
                "source_ip": alert.source_ip,
                "target_asset": alert.target_asset,
                "user": alert.user,
            }
        )
    return data


@api_router.get("/containment-candidates")
def get_containment_candidates(
    status_filter: str = Query(default="PENDING", alias="status"),
    include_evaluation: bool = False,
    limit: int = 100,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_actor),
):
    _authorize(actor, "candidate:list")
    rows = list_candidates(
        db,
        status=status_filter,
        include_evaluation=include_evaluation,
        limit=limit,
    )
    return [_candidate_dict(db, row) for row in rows]


@api_router.post("/containment-candidates/{candidate_id}/approve")
def approve_containment_candidate(
    candidate_id: str,
    payload: CandidateDecisionRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_actor),
):
    _authorize(actor, "candidate:approve")
    try:
        return approve_candidate(
            db,
            candidate_id,
            actor=actor.name,
            role=actor.role,
            idempotency_key=payload.idempotency_key,
            operator_id=actor.operator_id,
            identity_type=actor.identity_type,
            require_initiator=True,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))


@api_router.post("/containment-candidates/{candidate_id}/reject")
def reject_containment_candidate(
    candidate_id: str,
    payload: CandidateDecisionRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_actor),
):
    _authorize(actor, "candidate:reject")
    try:
        return reject_candidate(
            db,
            candidate_id,
            actor=actor.name,
            role=actor.role,
            note=payload.note,
            operator_id=actor.operator_id,
            identity_type=actor.identity_type,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))


@api_router.get("/actions/adapters")
def get_action_adapters(db: Session = Depends(get_db)):
    """Configured containment adapter and its safety posture."""
    configured = configured_adapter_name()
    return {
        "configured": configured,
        "available": list(ADAPTER_NAMES),
        "known": configured in ADAPTER_NAMES,
        "real_actions_enabled": os.getenv("CAIRA_ALLOW_REAL_ACTIONS", "false").lower()
        == "true",
        "webhook_configured": bool(
            os.getenv("CAIRA_WEBHOOK_URL") and os.getenv("CAIRA_WEBHOOK_SECRET")
        ),
        "executions": db.query(ActionExecution).count(),
    }


@api_router.get("/actions/executions")
def get_action_executions(limit: int = 50, db: Session = Depends(get_db)):
    rows = (
        db.query(ActionExecution)
        .order_by(ActionExecution.id.desc())
        .limit(max(1, min(limit, 200)))
        .all()
    )
    return [
        {
            "execution_id": row.execution_id,
            "alert_id": row.alert_id,
            "action": row.action,
            "mode": row.mode,
            "status": row.status,
            "target": row.target,
            "adapter": row.adapter,
            "adapter_reference": row.adapter_reference,
            "error": row.error,
            "blast_radius": row.blast_radius,
            "reversible": row.reversible,
            "approved_by": row.approved_by,
            "created_at": row.created_at.isoformat() if row.created_at else None,
        }
        for row in rows
    ]


# --- DURABLE ASYNCHRONOUS INVESTIGATION JOBS ---
@api_router.post("/incidents/{alert_id_str}/investigate", status_code=status.HTTP_202_ACCEPTED)
def investigate_incident(
    alert_id_str: str,
    req: InvestigationRequest = InvestigationRequest(),
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key", max_length=200),
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_actor),
):
    """Queue an operational investigation and return without holding the request open."""
    _authorize(actor, "investigation:run")
    try:
        job = create_job(
            db,
            alert_id_str,
            req.scoring_method or "WEIGHTED_TRUST",
            actor.operator_id,
            idempotency_key,
            requested_by_role=actor.role,
            requested_by_name=actor.name,
            requested_by_type=actor.identity_type,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    logger.info(
        "investigation job accepted",
        extra={"event": "investigation_queued", "job_id": job.job_id, "alert_id": alert_id_str, "actor": actor.name, "operator_id": actor.operator_id, "role": actor.role},
    )
    return {
        "status": job.status,
        "job_id": job.job_id,
        "alert_id": job.alert_id,
        "status_url": f"/api/investigation-jobs/{job.job_id}",
        "result_url": f"/api/investigation-jobs/{job.job_id}/result",
    }


@api_router.get("/incidents/{alert_id_str}/investigations/latest")
def latest_investigation(alert_id_str: str, db: Session = Depends(get_db), actor: Actor = Depends(get_actor)):
    _authorize(actor, "investigation:run")
    from app.models.domain import InvestigationJob

    job = db.query(InvestigationJob).filter(
        InvestigationJob.alert_id == alert_id_str
    ).order_by(InvestigationJob.created_at.desc()).first()
    if not job:
        raise HTTPException(status_code=404, detail="No investigation job found for alert")
    return serialize_job(job)


@api_router.get("/investigation-jobs/{job_id}")
def get_investigation_job(job_id: str, db: Session = Depends(get_db), actor: Actor = Depends(get_actor)):
    _authorize(actor, "investigation:run")
    from app.models.domain import InvestigationJob

    job = db.query(InvestigationJob).filter(InvestigationJob.job_id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Investigation job not found")
    return serialize_job(job)


@api_router.get("/investigation-jobs/{job_id}/result")
def get_investigation_result(job_id: str, db: Session = Depends(get_db), actor: Actor = Depends(get_actor)):
    _authorize(actor, "investigation:run")
    from app.models.domain import InvestigationJob

    job = db.query(InvestigationJob).filter(InvestigationJob.job_id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Investigation job not found")
    if job.status not in ("SUCCEEDED", "FAILED", "CANCELLED"):
        raise HTTPException(status_code=409, detail="Investigation has not reached a terminal state")
    return {"job_id": job.job_id, "status": job.status, "result": json.loads(job.result) if job.result else None, "error": job.error}


@api_router.post("/investigation-jobs/{job_id}/cancel")
def cancel_investigation(job_id: str, db: Session = Depends(get_db), actor: Actor = Depends(get_actor)):
    _authorize(actor, "investigation:run")
    from app.models.domain import InvestigationJob

    job = db.query(InvestigationJob).filter(InvestigationJob.job_id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Investigation job not found")
    prior_status = job.status
    prior_cancel = bool(job.cancel_requested)
    updated = request_cancel(db, job)
    if updated.status != prior_status or bool(updated.cancel_requested) != prior_cancel:
        _audit_operator_event(db, updated.alert_id, "INVESTIGATION_CANCEL_REQUESTED", actor, {
            "job_id": updated.job_id, "previous_status": prior_status,
            "status": updated.status,
        })
    return serialize_job(updated)

@api_router.post("/incidents/{alert_id_str}/simulate-containment")
def simulate_containment(
    alert_id_str: str,
    payload: ActionRequest,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_actor),
):
    """Compatibility route that uses the same confidence-gated simulation policy."""
    _authorize(actor, "action:simulate")
    alert = db.query(Alert).filter(Alert.alert_id == alert_id_str).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    try:
        result = simulate_decision_action(
            db,
            alert_id=alert_id_str,
            action=payload.action,
            confidence=_latest_confidence(db, alert_id_str),
            idempotency_key=payload.idempotency_key,
            asset_criticality=_asset_criticality(db, alert),
            approved_by=_approved_by(actor, payload.approved_by),
            initiated_by=actor.operator_id,
            approved_by_role=actor.role if payload.approved_by else None,
            executed_by=actor.operator_id,
            executed_by_role=actor.role,
        )
        append_audit_record(
            db,
            alert_id_str,
            "ACTION_SIMULATION_REQUESTED",
            json.dumps({**actor.as_dict(), **result}, sort_keys=True, default=str),
            reasoning_step="Gated action simulation evaluated and recorded.",
        )
        db.commit()
        result["safety_banner"] = "SIMULATION MODE — NO REAL INFRASTRUCTURE MODIFIED"
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@api_router.post("/incidents/{alert_id_str}/escalate")
def escalate_incident(
    alert_id_str: str, db: Session = Depends(get_db), actor: Actor = Depends(get_actor)
):
    """Escalate an alert with explicit authorization and a hash-chained audit event."""
    _authorize(actor, "incident:escalate")
    alert = db.query(Alert).filter(Alert.alert_id == alert_id_str).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    if alert.status != "ESCALATED":
        previous_status = alert.status
        alert.status = "ESCALATED"
        append_audit_record(
            db,
            alert_id_str,
            "INCIDENT_ESCALATED",
            json.dumps(
                {**actor.as_dict(), "previous_status": previous_status},
                sort_keys=True,
            ),
            reasoning_step="Alert escalated for human Tier-2 review.",
        )
        db.commit()

    evidence_items = db.query(Evidence).filter(Evidence.alert_id == alert_id_str).all()
    decision = (
        db.query(Decision).filter(Decision.alert_id == alert_id_str)
        .order_by(Decision.id.desc()).first()
    )
    return {
        "status": "ESCALATED_TO_HUMAN",
        "alert_id": alert_id_str,
        "escalation_queue": "Tier-2 SOC Analyst Worklist",
        "analyst_brief": {
            "incident_summary": f"Incident {alert_id_str} ({alert.type}) escalated for human review.",
            "severity": alert.severity,
            "target_asset": alert.target_asset,
            "evidence_collected_count": len(evidence_items),
            "classification": decision.classification if decision else "PENDING",
            "confidence": decision.confidence if decision else None,
            "decision_reason": decision.decision_reason if decision else "Investigation has not completed.",
            "recommended_investigation_steps": [
                "Review the cited evidence and verify the source telemetry.",
                "Confirm asset ownership and business criticality.",
                "Document the disposition before any containment action.",
            ],
        },
    }

# --- INVESTIGATIVE TOOLS ---
@api_router.post("/tools/log-lookup")
def tool_log_lookup(user: str, db: Session = Depends(get_db)):
    res = log_lookup(db, user)
    tier, weight, reason = assign_trust_tier("Log Lookup", "SIEM Event Log")
    return {
        "tool_name": res.source_tool,
        "content": res.content,
        "evidence_score": res.raw_strength,
        "trust_tier": tier,
        "trust_weight": weight,
        "reason": reason
    }

@api_router.post("/tools/threat-intel")
def tool_threat_intel(ip: str, db: Session = Depends(get_db)):
    result = lookup_threat_intel(db, ip)
    if result.evidence is None:
        status_code = (
            status.HTTP_504_GATEWAY_TIMEOUT
            if result.status is ThreatIntelStatus.TIMEOUT
            else status.HTTP_503_SERVICE_UNAVAILABLE
        )
        raise HTTPException(
            status_code=status_code,
            detail={
                "status": result.status.value,
                "provider": result.provider,
                "query": result.query,
                "error": result.error or "Threat-intel provider unavailable",
                "retryable": result.retryable,
            },
        )
    evidence = result.evidence
    weight = {
        "VERIFIED": 1.0,
        "CORROBORATED": 0.6,
        "UNTRUSTED": 0.2,
    }.get(evidence.trust_tier.upper(), 0.2)
    return {
        "tool_name": evidence.source_tool,
        "content": evidence.content,
        "evidence_score": evidence.raw_strength,
        "trust_tier": evidence.trust_tier.upper(),
        "trust_weight": weight,
        "reason": f"Threat intelligence from {result.provider} ({result.status.value}).",
        "status": result.status.value,
        "provider": result.provider,
        "stale": result.stale,
    }


@api_router.get("/integrations/threat-intel/health")
def threat_intel_integration_health(
    actor: Actor = Depends(get_actor),
):
    _authorize(actor, "investigation:run")
    return threat_intel_health_snapshot()

@api_router.post("/tools/asset-criticality")
def tool_asset_criticality(user_or_asset: str, db: Session = Depends(get_db)):
    res = asset_criticality_lookup(db, user_or_asset)
    tier, weight, reason = assign_trust_tier("Asset Criticality", "CMDB Record")
    return {
        "tool_name": res.source_tool,
        "content": res.content,
        "evidence_score": res.raw_strength,
        "trust_tier": tier,
        "trust_weight": weight,
        "reason": reason
    }

# --- EVIDENCE & DECISION ---
@api_router.get("/evidence", response_model=List[EvidenceResponse])
def get_all_evidence(db: Session = Depends(get_db)):
    return db.query(Evidence).all()

@api_router.get("/evidence/{alert_id_str}", response_model=List[EvidenceResponse])
def get_evidence(alert_id_str: str, db: Session = Depends(get_db)):
    return db.query(Evidence).filter(Evidence.alert_id == alert_id_str).all()

@api_router.get("/decisions", response_model=List[DecisionResponse])
def get_all_decisions(db: Session = Depends(get_db)):
    return db.query(Decision).all()

@api_router.post("/decision/calculate")
def calculate_decision_preview(payload: Dict[str, Any]):
    evidence_items = payload.get("evidence", [])
    method = payload.get("scoring_method", "WEIGHTED_TRUST")
    alert_info = payload.get("alert", {"alert_id": "ALT-PREVIEW", "type": "Simulation"})

    conf_data = calculate_confidence(evidence_items, method=method)
    decision_eval = evaluate_decision(conf_data, alert_info, evidence_items)
    return {
        "confidence_data": conf_data,
        "decision_evaluation": decision_eval
    }

# --- AUDIT TRAIL ENDPOINTS ---
@api_router.get("/incidents/{alert_id_str}/audit", response_model=List[AuditTrailResponse])
def get_incident_audit(alert_id_str: str, db: Session = Depends(get_db)):
    return db.query(AuditTrail).filter(AuditTrail.alert_id == alert_id_str).order_by(AuditTrail.id.asc()).all()

@api_router.get("/audit/all", response_model=List[AuditTrailResponse])
def get_all_audit_trails(db: Session = Depends(get_db)):
    return db.query(AuditTrail).order_by(AuditTrail.id.asc()).all()

@api_router.post("/audit/verify")
def verify_audit(db: Session = Depends(get_db)):
    records = db.query(AuditTrail).order_by(AuditTrail.id.asc()).all()
    record_dicts = [
        {
            "previous_hash": r.previous_hash,
            "current_hash": r.current_hash,
            "timestamp": r.timestamp,
            "event_type": r.event_type,
            "event_content": r.event_content
        }
        for r in records
    ]
    return verify_audit_chain(record_dicts)

# --- EVALUATION HARNESS ENDPOINTS ---
@api_router.post("/evaluation/run")
def run_evaluation(agent_version: str = "CAIRA-v1.0", db: Session = Depends(get_db)):
    harness_result = run_evaluation_harness(db, agent_type=agent_version)
    records = harness_result["evaluation_records"]
    return {
        "agent_version": agent_version,
        "evaluation_run_id": harness_result["evaluation_run_id"],
        "synthetic": harness_result.get("synthetic", True),
        "metric_source": harness_result.get("metric_source", "synthetic_scenario_config"),
        "total_scenarios": len(records),
        "results": [
            {
                "scenario_id": r.scenario_id,
                "scenario_name": r.scenario_name,
                "confidence": r.confidence,
                "predicted_class": r.predicted_class,
                "expected_class": r.expected_class,
                "action": r.action,
                "egar": r.egar,
                "false_positive": r.false_positive,
                "audit_completeness": r.audit_completeness,
                "traceability": r.traceability,
                "ttfc": r.ttfc,
                "blast_radius": r.blast_radius
            }
            for r in records
        ]
    }

@api_router.get("/evaluation/calibration")
def get_evaluation_calibration(
    agent_version: str = "CAIRA-v1.0", db: Session = Depends(get_db)
):
    """Reliability diagram, Brier score, and ECE over stored evaluation rows."""
    return build_calibration_report(db, agent_version=agent_version)


@api_router.get("/evaluation/policy")
def get_confidence_policy():
    """The active thresholds and trust weights used by the decision engine."""
    return confidence_thresholds()


@api_router.get("/evaluation/results")
def get_evaluation_results(db: Session = Depends(get_db)):
    caira_results = db.query(Evaluation).filter(Evaluation.agent_version == "CAIRA-v1.0").all()
    baseline_results = db.query(Evaluation).filter(Evaluation.agent_version == "Baseline-Mock").all()

    def calc_summary(res_list):
        if not res_list:
            return {"egar": 0.0, "fp_rate": 0.0, "audit_completeness": 0.0, "avg_confidence": 0.0}
        total = len(res_list)
        return {
            "egar": round(sum(r.egar for r in res_list) / total, 4),
            "fp_rate": round(sum(1 for r in res_list if r.false_positive) / total, 4),
            "audit_completeness": round(sum(r.audit_completeness for r in res_list) / total, 4),
            "traceability": round(sum(r.traceability for r in res_list) / total, 4),
            "avg_confidence": round(sum(r.confidence for r in res_list) / total, 4),
            "avg_ttfc": round(sum(r.ttfc for r in res_list) / total, 2)
        }

    return {
        "synthetic": False,
        "metric_source": (
            "executed_investigation_pipeline"
            if caira_results
            else "no_caira_results"
        ),
        "baseline_synthetic": True,
        "caira_metrics": calc_summary(caira_results),
        "baseline_metrics": calc_summary(baseline_results),
        "scenarios": [
            {
                "id": r.id,
                "scenario_id": r.scenario_id,
                "scenario_name": r.scenario_name,
                "confidence": r.confidence,
                "predicted": r.predicted_class,
                "expected": r.expected_class,
                "action": r.action,
                "egar": r.egar,
                "false_positive": r.false_positive
            }
            for r in caira_results
        ]
    }

# --- TIER-2 ANALYST FEEDBACK / ADAPTATION ---
def _feedback_dict(row) -> dict:
    return {
        "feedback_id": row.feedback_id,
        "alert_id": row.alert_id,
        "decision_id": row.decision_id,
        "analyst": row.analyst,
        "verdict": row.verdict,
        "rationale": row.rationale,
        "status": row.status,
        "claimed_by": row.claimed_by,
        "claimed_at": row.claimed_at,
        "resolved_at": row.resolved_at,
    }


@api_router.get("/tier2/queue")
def get_tier2_queue(db: Session = Depends(get_db), actor: Actor = Depends(get_actor)):
    _authorize(actor, "feedback:resolve")
    return tier2_queue(db)


@api_router.post("/tier2/{alert_id}/claim")
def claim_tier2_alert(alert_id: str, payload: FeedbackClaim, db: Session = Depends(get_db), actor: Actor = Depends(get_actor)):
    _authorize(actor, "feedback:claim")
    try:
        row = claim_alert(db, alert_id, actor.operator_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    _audit_operator_event(db, alert_id, "FEEDBACK_CLAIMED", actor, {"feedback_id": row.feedback_id})
    return _feedback_dict(row)


@api_router.post("/tier2/{alert_id}/resolve")
def resolve_tier2_alert(alert_id: str, payload: FeedbackResolve, db: Session = Depends(get_db), actor: Actor = Depends(get_actor)):
    _authorize(actor, "feedback:resolve")
    try:
        row = resolve_alert(
            db, alert_id, actor.operator_id, payload.verdict, payload.rationale
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    _audit_operator_event(db, alert_id, "FEEDBACK_RESOLVED", actor, {
        "feedback_id": row.feedback_id, "verdict": row.verdict,
        "rationale": row.rationale,
    })
    return _feedback_dict(row)


@api_router.get("/feedback")
def get_feedback(db: Session = Depends(get_db), actor: Actor = Depends(get_actor)):
    _authorize(actor, "feedback:resolve")
    return [_feedback_dict(row) for row in list_feedback(db)]


@api_router.post("/feedback/recalibrate")
def recalibrate_policy(apply: bool = False, db: Session = Depends(get_db), actor: Actor = Depends(get_actor)):
    _authorize(actor, "policy:apply" if apply else "policy:preview")
    result = recalibrate(db, apply=apply, actor=actor.operator_id)
    if apply and result.get("applied"):
        _audit_operator_event(db, "SYSTEM-POLICY", "POLICY_RECALIBRATED", actor, result)
    return result


@api_router.get("/evaluation/policy/versions")
def get_policy_versions(db: Session = Depends(get_db), actor: Actor = Depends(get_actor)):
    _authorize(actor, "policy:preview")
    return {
        "active": active_policy_version(db),
        "versions": list_policy_versions(db),
    }


@api_router.post("/evaluation/policy/versions/{version}/activate")
def activate_policy(version: str, db: Session = Depends(get_db), actor: Actor = Depends(get_actor)):
    _authorize(actor, "policy:apply")
    try:
        result = activate_policy_version(db, version, actor=actor.operator_id)
        _audit_operator_event(db, "SYSTEM-POLICY", "POLICY_VERSION_ACTIVATED", actor, {"version": version})
        return result
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@api_router.post("/evaluation/policy/reload")
def reload_policy(db: Session = Depends(get_db), actor: Actor = Depends(get_actor)):
    """Re-install the persisted active policy (useful after a restart/import)."""
    _authorize(actor, "policy:apply")
    policy = load_active_policy(db)
    result = {"loaded": policy is not None, "active": active_policy_version(db)}
    _audit_operator_event(db, "SYSTEM-POLICY", "POLICY_RELOADED", actor, result)
    return result


# --- OPERATIONS / OBSERVABILITY ---
@api_router.get("/telemetry")
def get_telemetry():
    """Per-investigation counters, latency percentiles, and recent spans."""
    return metrics.snapshot()


@api_router.get("/privacy/retention")
def get_retention_policy(db: Session = Depends(get_db)):
    """Retention windows and counts; audit records are always retained."""
    return retention_report(db)


@api_router.post("/privacy/redact")
def redact_sample(payload: Dict[str, Any]):
    """Preview PII redaction applied before logging or export."""
    return {"redacted": redact_payload(payload)}


# --- METRICS & DASHBOARD API ---
@api_router.get("/metrics")
def get_dashboard_metrics(db: Session = Depends(get_db)):
    # Operational metrics only — evaluation-generated records are excluded.
    operational_alerts = db.query(Alert).filter(Alert.is_evaluation.is_(False))
    total_alerts = operational_alerts.count()
    active_inv = operational_alerts.filter(Alert.status.in_(["INVESTIGATING", "INGESTED"])).count()

    decisions = db.query(Decision).filter(Decision.is_evaluation.is_(False)).all()
    malicious = sum(1 for d in decisions if d.classification == "MALICIOUS")
    uncertain = sum(1 for d in decisions if d.classification == "UNCERTAIN")
    benign = sum(1 for d in decisions if d.classification == "BENIGN")

    avg_conf = round(sum(d.confidence for d in decisions) / len(decisions), 4) if decisions else 0.0

    evidence_all = db.query(Evidence).filter(Evidence.is_evaluation.is_(False)).all()
    verified_cnt = sum(1 for e in evidence_all if e.trust_tier == "VERIFIED")
    corroborated_cnt = sum(1 for e in evidence_all if e.trust_tier == "CORROBORATED")
    untrusted_cnt = sum(1 for e in evidence_all if e.trust_tier == "UNTRUSTED")

    eval_results = db.query(Evaluation).filter(Evaluation.agent_version == "CAIRA-v1.0").all()
    fp_rate = round(sum(1 for r in eval_results if r.false_positive) / len(eval_results), 2) if eval_results else 0.0
    egar = round(sum(r.egar for r in eval_results) / len(eval_results), 2) if eval_results else 0.0

    audit_rows = db.query(AuditTrail).order_by(AuditTrail.id.asc()).all()
    audit_verification = verify_audit_chain([
        {
            "previous_hash": r.previous_hash,
            "current_hash": r.current_hash,
            "timestamp": r.timestamp,
            "event_type": r.event_type,
            "event_content": r.event_content,
        }
        for r in audit_rows
    ])
    audit_completeness = (
        round(1.0 - len(audit_verification["tampered_indices"]) / len(audit_rows), 4)
        if audit_rows
        else 1.0
    )

    recent_incidents = operational_alerts.order_by(Alert.id.desc()).limit(10).all()

    return {
        "statistics": {
            "total_alerts": total_alerts,
            "active_investigations": active_inv,
            "malicious_incidents": malicious,
            "uncertain_incidents": uncertain,
            "benign_incidents": benign,
            "average_confidence": avg_conf,
            "false_positive_rate": fp_rate,
            "audit_completeness": audit_completeness,
            "egar": egar
        },
        "distributions": {
            "classification": [
                {"name": "Malicious", "value": malicious, "color": "#ef4444"},
                {"name": "Uncertain", "value": uncertain, "color": "#f59e0b"},
                {"name": "Benign", "value": benign, "color": "#10b981"}
            ],
            "trust_tiers": [
                {"name": "Verified", "value": verified_cnt, "color": "#10b981"},
                {"name": "Corroborated", "value": corroborated_cnt, "color": "#3b82f6"},
                {"name": "Untrusted", "value": untrusted_cnt, "color": "#f59e0b"}
            ]
        },
        "recent_incidents": recent_incidents
    }

# --- SCENARIO GENERATOR API ---
@api_router.get("/scenarios", response_model=List[ScenarioResponse])
def get_scenarios(db: Session = Depends(get_db)):
    return db.query(Scenario).all()

@api_router.post("/scenarios", response_model=ScenarioResponse, status_code=status.HTTP_201_CREATED)
def create_scenario(payload: Dict[str, Any], db: Session = Depends(get_db), actor: Actor = Depends(get_actor)):
    _authorize(actor, "scenario:create")
    s_id = f"SCN-{db.query(Scenario).count() + 1:03d}"
    sc = Scenario(
        scenario_id=s_id,
        name=payload.get("name", "Custom Scenario"),
        description=payload.get("description", "User-defined adversarial test scenario."),
        category=payload.get("category", "Custom"),
        expected_result=payload.get("expected_result", "UNCERTAIN"),
        configuration=json.dumps(payload)
    )
    db.add(sc)
    db.commit()
    db.refresh(sc)
    _audit_operator_event(db, "SYSTEM-SCENARIO", "SCENARIO_CREATED", actor, {
        "scenario_id": sc.scenario_id, "name": sc.name, "category": sc.category,
    })
    return sc


@api_router.post("/scenarios/generate", status_code=status.HTTP_201_CREATED)
def generate_scenario_batch(
    count: int = 5,
    seed: int = 0,
    persist: bool = True,
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_actor),
):
    """Generate adversarial scenarios and optionally persist them for scoring."""
    _authorize(actor, "scenario:generate")
    specs = generate_scenarios(count=count, seed=seed)
    manifest = scenario_manifest(specs)
    manifest["actor"] = actor.as_dict()
    if persist:
        rows = persist_scenarios(db, specs)
        manifest["persisted"] = [
            {"scenario_id": row.scenario_id, "name": row.name} for row in rows
        ]
    else:
        manifest["persisted"] = []
    if persist:
        _audit_operator_event(db, "SYSTEM-SCENARIO", "SCENARIOS_GENERATED", actor, {
            "seed": seed, "count": len(specs), "scenario_ids": [row["scenario_id"] for row in manifest["persisted"]],
        })
    return manifest

# --- DATABASE SCHEMA VISUALIZER ---
@api_router.get("/schema")
def get_database_schema():
    return {
        "tables": [
            {
                "name": "alerts",
                "columns": ["id", "alert_id", "type", "severity", "source_ip", "destination_ip", "target_asset", "user", "description", "raw_payload", "status", "timestamp", "created_at"],
                "relations": ["evidence.alert_id", "tool_calls.alert_id", "decisions.alert_id", "audit_trails.alert_id"]
            },
            {
                "name": "evidence",
                "columns": ["id", "evidence_id", "alert_id", "tool_name", "evidence_type", "content", "evidence_score", "trust_tier", "trust_weight", "reason", "timestamp"],
                "relations": ["alerts.alert_id", "decisions.alert_id"]
            },
            {
                "name": "decisions",
                "columns": ["id", "alert_id", "confidence", "classification", "action", "scoring_method", "decision_reason", "timestamp"],
                "relations": ["alerts.alert_id", "audit_trails.decision_id"]
            },
            {
                "name": "audit_trails",
                "columns": ["id", "audit_id", "alert_id", "decision_id", "event_type", "reasoning_step", "evidence_ids", "event_content", "previous_hash", "current_hash", "verification_status", "timestamp"],
                "relations": ["alerts.alert_id", "decisions.id"]
            },
            {
                "name": "scenarios",
                "columns": ["id", "scenario_id", "name", "description", "category", "expected_result", "configuration"],
                "relations": ["evaluations.scenario_id"]
            },
            {
                "name": "evaluations",
                "columns": ["id", "scenario_id", "scenario_name", "agent_version", "confidence", "predicted_class", "expected_class", "action", "egar", "false_positive", "audit_completeness", "traceability", "ttfc", "blast_radius", "created_at"],
                "relations": ["scenarios.scenario_id"]
            },
            {
                "name": "tool_calls",
                "columns": ["id", "alert_id", "tool_name", "input_query", "output_result", "execution_time_ms", "timestamp"],
                "relations": ["alerts.alert_id"]
            }
        ]
    }

# --- REPORT GENERATION API ---
@api_router.get("/reports/{report_type}")
def generate_report(report_type: str, db: Session = Depends(get_db)):
    """Generate a correctly escaped CSV export with spreadsheet formula safety."""
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\r\n")

    def write_row(values):
        safe_values = []
        for value in values:
            text_value = "" if value is None else str(value)
            if text_value.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
                text_value = "'" + text_value
            safe_values.append(text_value)
        writer.writerow(safe_values)

    if report_type == "incident":
        write_row(["Incident ID", "Type", "Severity", "Source IP", "Target Asset", "Status", "Timestamp"])
        for alert in db.query(Alert).order_by(Alert.id.asc()).all():
            write_row([alert.alert_id, alert.type, alert.severity, alert.source_ip, alert.target_asset, alert.status, alert.timestamp])
    elif report_type == "audit":
        write_row(["Audit ID", "Alert ID", "Event Type", "Previous Hash", "Current Hash", "Verification Status", "Timestamp"])
        for audit in db.query(AuditTrail).order_by(AuditTrail.id.asc()).all():
            write_row([audit.audit_id, audit.alert_id, audit.event_type, audit.previous_hash, audit.current_hash, audit.verification_status, audit.timestamp])
    elif report_type == "evaluation":
        write_row(["Scenario ID", "Agent Version", "Confidence", "Predicted Class", "Expected Class", "Action", "EGAR", "False Positive", "Audit Completeness", "TTFC"])
        for evaluation in db.query(Evaluation).order_by(Evaluation.id.asc()).all():
            write_row([evaluation.scenario_id, evaluation.agent_version, evaluation.confidence, evaluation.predicted_class, evaluation.expected_class, evaluation.action, evaluation.egar, evaluation.false_positive, evaluation.audit_completeness, evaluation.ttfc])
    elif report_type == "scenario":
        write_row(["Scenario ID", "Name", "Category", "Expected Result", "Description"])
        for scenario in db.query(Scenario).order_by(Scenario.id.asc()).all():
            write_row([scenario.scenario_id, scenario.name, scenario.category, scenario.expected_result, scenario.description])
    else:
        raise HTTPException(status_code=404, detail="Unknown report type")

    filename = f"caira_{report_type}_report.csv"
    return Response(
        content=output.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@api_router.post("/admin/operators/authorization")
def change_operator_authorization(
    payload: Dict[str, Any],
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_actor),
):
    """Change an operator role or deprovision/reactivate the account."""
    if actor.role != "admin" or actor.identity_type != "operator":
        raise HTTPException(status_code=403, detail="An authenticated admin operator is required")
    operator_id = str(payload.get("operator_id", ""))
    if not operator_id:
        raise HTTPException(status_code=422, detail="operator_id is required")
    role = payload.get("role")
    active = payload.get("active")
    if role is not None and not isinstance(role, str):
        raise HTTPException(status_code=422, detail="role must be a string")
    if active is not None and not isinstance(active, bool):
        raise HTTPException(status_code=422, detail="active must be a boolean")
    try:
        result = update_operator(
            db, operator_id=operator_id, updated_by=actor.operator_id,
            role=role, active=active,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    _audit_operator_event(db, "SYSTEM-IDENTITY", "OPERATOR_AUTHORIZATION_CHANGED", actor, {
        **result, "target_operator_id": operator_id,
    })
    return result


@api_router.post("/admin/operators/sessions/revoke")
def revoke_operator_sessions_endpoint(
    payload: Dict[str, Any],
    db: Session = Depends(get_db),
    actor: Actor = Depends(get_actor),
):
    """Immediately revoke every active session belonging to an operator."""
    if actor.role != "admin" or actor.identity_type != "operator":
        raise HTTPException(status_code=403, detail="An authenticated admin operator is required")
    operator_id = str(payload.get("operator_id", ""))
    if not operator_id:
        raise HTTPException(status_code=422, detail="operator_id is required")
    count = revoke_operator_sessions(
        db, operator_id, revoked_by=actor.operator_id,
        reason="administrative revocation",
    )
    _audit_operator_event(db, "SYSTEM-IDENTITY", "OPERATOR_SESSIONS_REVOKED", actor, {
        "target_operator_id": operator_id, "revoked_count": count,
    })
    return {"operator_id": operator_id, "revoked_sessions": count}
