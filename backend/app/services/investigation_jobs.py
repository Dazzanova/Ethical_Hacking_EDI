"""Durable SQL-backed investigation job lifecycle and worker operations."""

import inspect
import json
import logging
import os
import signal
import socket
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Optional
from uuid import uuid4

from sqlalchemy import and_, or_, update
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models.domain import (
    AlertRecord,
    AuditTrailRow,
    DecisionRecord,
    Evidence,
    InvestigationJob,
    InvestigationJobRequestKey,
    ToolCall,
)

logger = logging.getLogger(__name__)
ACTIVE = ("QUEUED", "RUNNING")
TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")

MAX_ERROR_LENGTH = 2000

# Lease duration is intentionally long enough to cover a provider call while
# the heartbeat thread renews it. Tests override it for fast expiry checks.
LEASE_SECONDS = max(1, int(os.getenv("CAIRA_INVESTIGATION_LEASE_SECONDS", "45")))


class InvestigationCancelled(Exception):
    """Raised at a safe boundary when a running job was cancelled."""


class InvestigationLeaseLost(Exception):
    """Raised when a worker no longer owns the job lease."""


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def _lease_seconds(override: Optional[int] = None) -> int:
    return max(1, int(override or LEASE_SECONDS))


def _lease_predicate(worker_id: str, lease_token: Optional[str]):
    """The fencing predicate for a claim.

    A per-claim token is authoritative when present. It rotates on every claim,
    so a worker whose lease expired cannot pass the check even if the same
    ``worker_id`` string is reused by a restarted process.
    """
    if lease_token:
        return InvestigationJob.lease_token == lease_token
    return InvestigationJob.lease_owner == worker_id


def _owns(job: InvestigationJob, worker_id: str, lease_token: Optional[str] = None) -> bool:
    if lease_token:
        return job.lease_token == lease_token
    return job.lease_owner == worker_id


def _new_lease_token() -> str:
    return uuid4().hex


def create_job(
    db: Session,
    alert_id: str,
    scoring_method: str,
    requested_by: str,
    idempotency_key: Optional[str] = None,
    requested_by_role: Optional[str] = None,
    requested_by_name: Optional[str] = None,
    requested_by_type: Optional[str] = None,
) -> InvestigationJob:
    """Create or return the request's existing active/idempotent job."""
    def find_key_job():
        if not idempotency_key:
            return None
        mapping = db.query(InvestigationJobRequestKey).filter(
            InvestigationJobRequestKey.idempotency_key == idempotency_key
        ).first()
        if not mapping:
            return None
        existing = db.query(InvestigationJob).filter(InvestigationJob.job_id == mapping.job_id).first()
        if existing and existing.alert_id != alert_id:
            raise ValueError("Idempotency-Key is already associated with another alert")
        return existing

    existing = find_key_job()
    if existing:
        return existing

    active = db.query(InvestigationJob).filter(
        InvestigationJob.alert_id == alert_id,
        InvestigationJob.status.in_(ACTIVE),
    ).first()
    if active:
        if idempotency_key:
            db.add(InvestigationJobRequestKey(idempotency_key=idempotency_key, job_id=active.job_id))
            try:
                db.commit()
            except Exception:
                db.rollback()
                existing = find_key_job()
                if existing:
                    return existing
                raise
        return active

    alert = db.query(AlertRecord).filter(AlertRecord.alert_id == alert_id).first()
    if not alert:
        raise LookupError(f"Alert {alert_id} not found")
    if alert.is_evaluation:
        raise ValueError("Evaluation alerts cannot be queued through the operational API")

    job = InvestigationJob(
        job_id=f"INV-{uuid4().hex}",
        alert_id=alert_id,
        status="QUEUED",
        scoring_method=scoring_method or "WEIGHTED_TRUST",
        requested_by=requested_by,
        requested_by_name=requested_by_name,
        requested_by_role=requested_by_role,
        requested_by_type=requested_by_type,
        max_attempts=max(1, min(int(os.getenv("CAIRA_INVESTIGATION_MAX_ATTEMPTS", "3")), 8)),
        timeout_seconds=max(10, min(int(os.getenv("CAIRA_INVESTIGATION_TIMEOUT_SECONDS", "300")), 1800)),
        tool_states="{}",
        partial_evidence="[]",
    )
    db.add(job)
    db.flush()
    if idempotency_key:
        db.add(InvestigationJobRequestKey(idempotency_key=idempotency_key, job_id=job.job_id))
    from app.services.audit_appender import append_audit_record

    append_audit_record(
        db,
        alert_id,
        "INVESTIGATION_QUEUED",
        json.dumps({
            "job_id": job.job_id,
            "operator_id": requested_by,
            "operator_name": requested_by_name,
            "role": requested_by_role,
        }, sort_keys=True),
        reasoning_step="Investigation queued by authenticated operator.",
        investigation_job_id=job.job_id,
    )
    try:
        db.commit()
    except Exception:
        db.rollback()
        # Concurrent POSTs may race on the partial unique index. Return the
        # winning active job rather than leaking an integrity error.
        active = db.query(InvestigationJob).filter(
            InvestigationJob.alert_id == alert_id,
            InvestigationJob.status.in_(ACTIVE),
        ).first()
        if active:
            return active
        existing = find_key_job()
        if existing:
            return existing
        raise
    db.refresh(job)
    return job


def serialize_job(job: InvestigationJob, include_result: bool = True) -> dict[str, Any]:
    def parse(raw: Optional[str], fallback):
        try:
            return json.loads(raw) if raw else fallback
        except (TypeError, json.JSONDecodeError):
            return fallback

    result = {
        "job_id": job.job_id,
        "alert_id": job.alert_id,
        "status": job.status,
        "attempt": job.attempt,
        "max_attempts": job.max_attempts,
        "progress": job.progress,
        "current_stage": job.current_stage,
        "tool_states": parse(job.tool_states, {}),
        "partial_evidence": parse(job.partial_evidence, []),
        "error": job.error,
        "cancel_requested": bool(job.cancel_requested),
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "updated_at": job.updated_at.isoformat() if job.updated_at else None,
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
    }
    if include_result:
        result["result"] = parse(job.result, None)
    return result


def request_cancel(db: Session, job: InvestigationJob) -> InvestigationJob:
    """Cancel queued work atomically or signal a running worker at safe boundaries."""
    for _ in range(2):
        now = utcnow()
        if job.status == "QUEUED":
            changed = db.execute(
                update(InvestigationJob)
                .where(InvestigationJob.id == job.id, InvestigationJob.status == "QUEUED")
                .values(
                    status="CANCELLED",
                    current_stage="CANCELLED",
                    finished_at=now,
                    updated_at=now,
                    lease_owner=None,
                    lease_token=None,
                )
            ).rowcount
        elif job.status == "RUNNING":
            changed = db.execute(
                update(InvestigationJob)
                .where(InvestigationJob.id == job.id, InvestigationJob.status == "RUNNING")
                .values(cancel_requested=True, updated_at=now)
            ).rowcount
        else:
            break
        db.commit()
        db.refresh(job)
        if changed:
            break
    return job


def _claim_specific_job(
    db: Session, job: InvestigationJob, worker_id: str, lease_seconds: int
) -> Optional[str]:
    """Atomically claim a known QUEUED job (used by direct ``process_job``)."""
    now = utcnow()
    token = _new_lease_token()
    result = db.execute(
        update(InvestigationJob)
        .where(
            InvestigationJob.id == job.id,
            InvestigationJob.status == "QUEUED",
            InvestigationJob.attempt < InvestigationJob.max_attempts,
        )
        .values(
            status="RUNNING",
            attempt=InvestigationJob.attempt + 1,
            lease_owner=worker_id,
            lease_token=token,
            lease_expires_at=now + timedelta(seconds=lease_seconds),
            next_retry_at=None,
            started_at=job.started_at or now,
            current_stage="STARTING",
            updated_at=now,
            error=None,
        )
    )
    if not result.rowcount:
        db.rollback()
        return None
    db.commit()
    return token


def claim_next_job_with_lease(
    db: Session, worker_id: str, lease_seconds: int = LEASE_SECONDS
) -> Optional[tuple[str, str]]:
    """Atomically claim one queued or expired-lease job across worker processes.

    Returns ``(job_id, lease_token)``. The token rotates on every claim and is
    required for every subsequent state-changing write.
    """
    now = utcnow()
    eligible = or_(
        and_(
            InvestigationJob.status == "QUEUED",
            or_(InvestigationJob.next_retry_at.is_(None), InvestigationJob.next_retry_at <= now),
        ),
        and_(InvestigationJob.status == "RUNNING", InvestigationJob.lease_expires_at <= now),
    )
    candidates = db.query(InvestigationJob).filter(
        eligible,
        InvestigationJob.attempt < InvestigationJob.max_attempts,
    ).order_by(InvestigationJob.created_at.asc()).limit(10).all()
    for candidate in candidates:
        # A committed decision is authoritative even if the job row is stale.
        # Reconcile it instead of consuming another attempt.
        decision = db.query(DecisionRecord).filter(
            DecisionRecord.investigation_job_id == candidate.job_id
        ).first()
        if decision:
            _reconcile_succeeded(db, candidate, decision, commit=False)
            continue
        token = _new_lease_token()
        result = db.execute(
            update(InvestigationJob)
            .where(
                InvestigationJob.id == candidate.id,
                eligible,
                InvestigationJob.attempt < InvestigationJob.max_attempts,
            )
            .values(
                status="RUNNING",
                attempt=InvestigationJob.attempt + 1,
                lease_owner=worker_id,
                lease_token=token,
                lease_expires_at=now + timedelta(seconds=lease_seconds),
                next_retry_at=None,
                started_at=candidate.started_at or now,
                current_stage="STARTING",
                updated_at=now,
                error=None,
            )
        )
        if result.rowcount:
            db.commit()
            return candidate.job_id, token
    # An expired job that exhausted its budget cannot be rerun. Reconcile its
    # unique decision marker first in case the process died after artifact commit.
    exhausted = db.query(InvestigationJob).filter(
        InvestigationJob.status == "RUNNING",
        InvestigationJob.lease_expires_at <= now,
        InvestigationJob.attempt >= InvestigationJob.max_attempts,
    ).all()
    for job in exhausted:
        decision = db.query(DecisionRecord).filter(
            DecisionRecord.investigation_job_id == job.job_id
        ).first()
        if decision:
            _reconcile_succeeded(db, job, decision, commit=False)
        else:
            db.execute(
                update(InvestigationJob)
                .where(
                    InvestigationJob.id == job.id,
                    InvestigationJob.status == "RUNNING",
                    InvestigationJob.lease_expires_at <= now,
                    InvestigationJob.attempt >= InvestigationJob.max_attempts,
                )
                .values(
                    status="FAILED",
                    current_stage="FAILED",
                    error="Worker lease expired after maximum attempts",
                    finished_at=now,
                    updated_at=now,
                    lease_owner=None,
                    lease_token=None,
                )
            )
    db.commit()
    return None


def claim_next_job(db: Session, worker_id: str, lease_seconds: int = LEASE_SECONDS) -> Optional[str]:
    """Backward-compatible claim returning only the job id."""
    claimed = claim_next_job_with_lease(db, worker_id, lease_seconds=lease_seconds)
    return claimed[0] if claimed else None


def _result_payload(pipeline_result: dict) -> dict:
    decision = pipeline_result["decision"]
    audit = pipeline_result["audit"]
    return {
        "confidence": pipeline_result["confidence"],
        "decision": {
            "id": decision.id,
            "confidence": decision.confidence,
            "classification": decision.classification,
            "action": decision.action,
            "decision_reason": decision.decision_reason,
        },
        "evidence_count": len(pipeline_result["evidence"]),
        "audit_id": audit.audit_id,
        "tool_count": len(pipeline_result["tool_calls"]),
    }


def _result_payload_for_decision(
    db: Session, job_id: str, decision: DecisionRecord
) -> dict:
    audit = db.query(AuditTrailRow).filter(
        AuditTrailRow.investigation_job_id == job_id
    ).first()
    evidence_count = db.query(Evidence).filter(
        Evidence.investigation_job_id == job_id
    ).count()
    tool_count = db.query(ToolCall).filter(
        ToolCall.investigation_job_id == job_id
    ).count()
    return {
        "confidence": decision.confidence,
        "decision": {
            "id": decision.id,
            "confidence": decision.confidence,
            "classification": decision.classification,
            "action": decision.action,
            "decision_reason": decision.decision_reason,
        },
        "evidence_count": evidence_count,
        "audit_id": audit.audit_id if audit else None,
        "tool_count": tool_count,
    }


def _reconcile_succeeded(
    db: Session,
    job: InvestigationJob,
    decision: Optional[DecisionRecord] = None,
    commit: bool = True,
) -> bool:
    """Mark a job whose decision is durable as succeeded, without rerunning it.

    The unique decision marker is authoritative across crashes. This transition
    deliberately does not require the current lease: the artifacts are already
    committed, so no worker should be able to execute the job again.
    """
    if job.status == "SUCCEEDED":
        return True
    decision = decision or db.query(DecisionRecord).filter(
        DecisionRecord.investigation_job_id == job.job_id
    ).first()
    if not decision:
        return False
    now = utcnow()
    values: dict[str, Any] = {
        "status": "SUCCEEDED",
        "current_stage": "SUCCEEDED",
        "progress": 100,
        "error": None,
        "finished_at": now,
        "updated_at": now,
        "lease_owner": None,
        "lease_token": None,
    }
    if not job.result:
        values["result"] = json.dumps(
            _result_payload_for_decision(db, job.job_id, decision),
            sort_keys=True,
            default=str,
        )
    result = db.execute(
        update(InvestigationJob)
        .where(
            InvestigationJob.id == job.id,
            InvestigationJob.status != "SUCCEEDED",
        )
        .values(**values)
    )
    if commit:
        db.commit()
    return bool(result.rowcount)


def assert_lease(
    db: Session, job_id: str, worker_id: str, lease_token: Optional[str] = None
) -> InvestigationJob:
    """Fail unless the caller currently owns a RUNNING job."""
    job = db.query(InvestigationJob).filter(
        InvestigationJob.job_id == job_id,
        InvestigationJob.status == "RUNNING",
        _lease_predicate(worker_id, lease_token),
    ).with_for_update().first()
    if not job:
        raise InvestigationLeaseLost(
            f"Investigation job {job_id} is owned by another worker"
        )
    return job


def finalize_job_in_transaction(
    db: Session,
    job_id: str,
    worker_id: str,
    lease_token: Optional[str],
    result_payload: dict,
) -> None:
    """Fence the lease and mark the job succeeded inside the artifact transaction.

    The conditional UPDATE is the fencing point: only the current lease token
    can transition the job. It runs in the same database transaction as the
    Evidence, ToolCall, Decision and audit rows, so a stale worker's artifacts
    are rolled back with the failed lease check.
    """
    now = utcnow()
    result = db.execute(
        update(InvestigationJob)
        .where(
            InvestigationJob.job_id == job_id,
            InvestigationJob.status == "RUNNING",
            _lease_predicate(worker_id, lease_token),
        )
        .values(
            status="SUCCEEDED",
            current_stage="SUCCEEDED",
            progress=100,
            result=json.dumps(result_payload, sort_keys=True, default=str),
            error=None,
            finished_at=now,
            updated_at=now,
            lease_owner=None,
            lease_token=None,
        )
    )
    if not result.rowcount:
        raise InvestigationLeaseLost(
            f"Investigation job {job_id} is owned by another worker"
        )


def _transition_after_failure(
    db: Session,
    job_id: str,
    worker_id: str,
    lease_token: Optional[str],
    message: str,
    cancelled: bool = False,
) -> bool:
    """Retry, fail or cancel a job only while the caller still owns its lease."""
    job = db.query(InvestigationJob).filter(InvestigationJob.job_id == job_id).first()
    if not job or job.status != "RUNNING" or not _owns(job, worker_id, lease_token):
        db.rollback()
        return False

    now = utcnow()
    values: dict[str, Any] = {
        "error": message[:MAX_ERROR_LENGTH],
        "lease_owner": None,
        "lease_token": None,
        "updated_at": now,
    }
    if cancelled or job.cancel_requested:
        values.update(
            status="CANCELLED",
            current_stage="CANCELLED",
            finished_at=now,
        )
    elif job.attempt < job.max_attempts:
        delay = min(30, 2 ** max(job.attempt - 1, 0))
        values.update(
            status="QUEUED",
            current_stage="RETRY_WAIT",
            next_retry_at=now + timedelta(seconds=delay),
        )
    else:
        values.update(
            status="FAILED",
            current_stage="FAILED",
            finished_at=now,
        )

    result = db.execute(
        update(InvestigationJob)
        .where(
            InvestigationJob.job_id == job_id,
            InvestigationJob.status == "RUNNING",
            _lease_predicate(worker_id, lease_token),
        )
        .values(**values)
    )
    if not result.rowcount:
        db.rollback()
        return False
    db.commit()
    return True


def _signal_timeout(seconds: int):
    """Hard deadline for the standalone Unix worker's main thread."""
    old_handler = signal.getsignal(signal.SIGALRM)
    old_timer = signal.getitimer(signal.ITIMER_REAL)

    def timeout_handler(_signum, _frame):
        raise TimeoutError(f"Investigation exceeded its {seconds}s deadline")

    signal.signal(signal.SIGALRM, timeout_handler)
    signal.setitimer(signal.ITIMER_REAL, seconds)

    def restore():
        signal.setitimer(signal.ITIMER_REAL, *old_timer)
        signal.signal(signal.SIGALRM, old_handler)

    return restore


def _call_pipeline(
    pipeline: Callable,
    db: Session,
    alert_id: str,
    scoring_method: str,
    report: Callable,
    job_id: str,
    worker_id: str,
    lease_token: Optional[str],
):
    """Pass fencing context only to pipelines that accept it.

    Custom/test pipelines written before lease tokens existed keep working; the
    worker then performs a fenced terminal transition after the pipeline returns.
    """
    kwargs: dict[str, Any] = {
        "scoring_method": scoring_method,
        "progress_callback": report,
        "investigation_job_id": job_id,
    }
    try:
        parameters = inspect.signature(pipeline).parameters.values()
    except (TypeError, ValueError):
        parameters = ()
    accepts_kwargs = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters)
    names = {p.name for p in parameters}
    if accepts_kwargs or "worker_id" in names:
        kwargs["worker_id"] = worker_id
    if accepts_kwargs or "lease_token" in names:
        kwargs["lease_token"] = lease_token
    return pipeline(db, alert_id, **kwargs)


def process_job(
    db: Session,
    job_id: str,
    pipeline: Optional[Callable] = None,
    session_factory: Callable = SessionLocal,
    worker_id: str = "test-worker",
    lease_token: Optional[str] = None,
    lease_seconds: Optional[int] = None,
) -> InvestigationJob:
    """Run one claimed job; artifact persistence remains atomic and fenced."""
    from app.services.investigation_integrated import run_investigation_pipeline_integrated

    pipeline = pipeline or run_investigation_pipeline_integrated
    job = db.query(InvestigationJob).filter(InvestigationJob.job_id == job_id).first()
    if not job:
        raise LookupError(f"Investigation job {job_id} not found")

    # If the artifact transaction committed before a worker crash, the unique
    # decision marker is authoritative; never rerun or duplicate artifacts.
    committed = db.query(DecisionRecord).filter(
        DecisionRecord.investigation_job_id == job_id
    ).first()
    if committed:
        _reconcile_succeeded(db, job, committed)
        db.refresh(job)
        return job

    if job.status in TERMINAL:
        return job

    if job.status == "QUEUED":
        token = _claim_specific_job(db, job, worker_id, _lease_seconds(lease_seconds))
        if not token:
            db.refresh(job)
            return job
        lease_token = token
        db.refresh(job)
    elif job.status == "RUNNING":
        if not _owns(job, worker_id, lease_token):
            # A stale worker must not touch a job another worker now owns.
            return job
        lease_token = lease_token or job.lease_token
    else:
        return job

    lease_seconds = _lease_seconds(lease_seconds)
    heartbeat_interval = max(1.0, min(lease_seconds / 3, 15.0))
    effective_worker = worker_id
    effective_token = lease_token

    def report(event: dict) -> None:
        progress_db = session_factory()
        try:
            current = progress_db.query(InvestigationJob).filter(
                InvestigationJob.job_id == job_id
            ).first()
            if not current:
                raise LookupError(f"Investigation job {job_id} disappeared")
            # Terminal work is durable; late progress callbacks are harmless.
            if current.status in TERMINAL:
                return
            if current.status != "RUNNING" or not _owns(current, effective_worker, effective_token):
                raise InvestigationLeaseLost(
                    f"Investigation job {job_id} is owned by another worker"
                )
            now = utcnow()
            values: dict[str, Any] = {
                "lease_expires_at": now + timedelta(seconds=lease_seconds),
                "updated_at": now,
            }
            kind = event.get("event")
            if kind == "stage":
                values["current_stage"] = str(event.get("stage", "RUNNING"))[:80]
                values["progress"] = max(
                    current.progress, min(float(event.get("progress", current.progress)), 95)
                )
            elif kind in ("tool_started", "tool_succeeded", "tool_failed"):
                tools = json.loads(current.tool_states or "{}")
                name = str(event.get("tool", "unknown"))
                state = {"status": kind.removeprefix("tool_").upper(), "updated_at": now.isoformat()}
                if event.get("error"):
                    state["error"] = str(event["error"])[:500]
                tools[name] = state
                values["tool_states"] = json.dumps(tools, sort_keys=True)
                if kind == "tool_succeeded" and event.get("evidence"):
                    evidence = json.loads(current.partial_evidence or "[]")
                    item = event["evidence"]
                    evidence = [row for row in evidence if row.get("source_tool") != item.get("source_tool")]
                    evidence.append(item)
                    values["partial_evidence"] = json.dumps(evidence, sort_keys=True, default=str)
                    values["progress"] = max(current.progress, min(25 + 20 * len(evidence), 75))
            result = progress_db.execute(
                update(InvestigationJob)
                .where(
                    InvestigationJob.job_id == job_id,
                    InvestigationJob.status == "RUNNING",
                    _lease_predicate(effective_worker, effective_token),
                )
                .values(**values)
            )
            if not result.rowcount:
                raise InvestigationLeaseLost(
                    f"Investigation job {job_id} is owned by another worker"
                )
            progress_db.commit()
        finally:
            progress_db.close()

    timeout_seconds = max(1, int(job.timeout_seconds or 300))
    restore_alarm = None
    heartbeat_stop = threading.Event()

    def heartbeat_loop():
        while not heartbeat_stop.wait(heartbeat_interval):
            heartbeat_db = session_factory()
            try:
                now = utcnow()
                result = heartbeat_db.execute(
                    update(InvestigationJob)
                    .where(
                        InvestigationJob.job_id == job_id,
                        InvestigationJob.status == "RUNNING",
                        _lease_predicate(effective_worker, effective_token),
                    )
                    .values(
                        lease_expires_at=now + timedelta(seconds=lease_seconds),
                        updated_at=now,
                    )
                )
                if result.rowcount:
                    heartbeat_db.commit()
                else:
                    heartbeat_db.rollback()
                    logger.warning("Investigation heartbeat lost lease for %s", job_id)
            except Exception:
                heartbeat_db.rollback()
                logger.exception("Investigation heartbeat failed for %s", job_id)
            finally:
                heartbeat_db.close()

    heartbeat_thread = threading.Thread(
        target=heartbeat_loop, name=f"job-heartbeat-{job_id}", daemon=True
    )
    heartbeat_thread.start()
    if hasattr(signal, "SIGALRM") and threading.current_thread() is threading.main_thread():
        restore_alarm = _signal_timeout(timeout_seconds)
    watchdog_stop = threading.Event()

    def timeout_watchdog():
        """Enforce the deadline when SIGALRM is unavailable (non-main thread)."""
        if watchdog_stop.wait(timeout_seconds):
            return
        timeout_db = session_factory()
        try:
            _transition_after_failure(
                timeout_db,
                job_id,
                effective_worker,
                effective_token,
                f"TimeoutError: Investigation exceeded its {timeout_seconds}s deadline",
            )
        except Exception:
            timeout_db.rollback()
            logger.exception("Investigation timeout watchdog failed for %s", job_id)
        finally:
            timeout_db.close()

    watchdog_thread = None
    if restore_alarm is None:
        watchdog_thread = threading.Thread(
            target=timeout_watchdog, name=f"job-timeout-{job_id}", daemon=True
        )
        watchdog_thread.start()

    try:
        # End any read transaction before callbacks update the job from their
        # own sessions. The pipeline reloads the alert before final persistence.
        db.rollback()
        from app.services.observability import investigation_span

        with investigation_span(job.alert_id) as span:
            result = _call_pipeline(
                pipeline,
                db,
                job.alert_id,
                job.scoring_method,
                report,
                job_id,
                effective_worker,
                effective_token,
            )
            span["confidence"] = result["confidence"]
            span["classification"] = result["decision"].classification
        job = db.query(InvestigationJob).filter(InvestigationJob.job_id == job_id).first()
        if job.status == "SUCCEEDED":
            # The pipeline finalized the job inside the artifact transaction.
            db.refresh(job)
            return job
        committed = db.query(DecisionRecord).filter(
            DecisionRecord.investigation_job_id == job_id
        ).first()
        if committed:
            # Some custom pipelines commit artifacts without finalizing the job.
            # The durable decision marker wins over a late cancellation flag.
            _reconcile_succeeded(db, job, committed)
            db.refresh(job)
            return job
        if job.cancel_requested:
            _transition_after_failure(
                db,
                job_id,
                effective_worker,
                effective_token,
                "Investigation cancellation requested",
                cancelled=True,
            )
            db.refresh(job)
            return job
        try:
            finalize_job_in_transaction(
                db, job_id, effective_worker, effective_token, _result_payload(result)
            )
            db.commit()
        except InvestigationLeaseLost:
            db.rollback()
            db.refresh(job)
            return job
    except InvestigationLeaseLost:
        db.rollback()
        job = db.query(InvestigationJob).filter(InvestigationJob.job_id == job_id).first()
        return job
    except InvestigationCancelled:
        db.rollback()
        job = db.query(InvestigationJob).filter(InvestigationJob.job_id == job_id).first()
        committed = db.query(DecisionRecord).filter(
            DecisionRecord.investigation_job_id == job_id
        ).first()
        if committed:
            _reconcile_succeeded(db, job, committed)
        else:
            _transition_after_failure(
                db,
                job_id,
                effective_worker,
                effective_token,
                "Investigation cancellation requested",
                cancelled=True,
            )
        db.refresh(job)
        return job
    except Exception as exc:
        db.rollback()
        job = db.query(InvestigationJob).filter(InvestigationJob.job_id == job_id).first()
        attempt = job.attempt
        committed = db.query(DecisionRecord).filter(
            DecisionRecord.investigation_job_id == job_id
        ).first()
        if committed:
            # Covers commit succeeded but worker lost its acknowledgement.
            _reconcile_succeeded(db, job, committed)
            db.refresh(job)
            return job
        _transition_after_failure(
            db,
            job_id,
            effective_worker,
            effective_token,
            f"{type(exc).__name__}: {exc}",
        )
        logger.exception("Investigation job %s attempt %s failed", job_id, attempt)
        db.refresh(job)
        return job
    finally:
        heartbeat_stop.set()
        watchdog_stop.set()
        if heartbeat_thread.is_alive():
            heartbeat_thread.join(timeout=2)
        if watchdog_thread is not None and watchdog_thread.is_alive():
            watchdog_thread.join(timeout=2)
        if restore_alarm:
            restore_alarm()
    db.refresh(job)
    return job


def run_worker(poll_seconds: float = 1.0, worker_id: Optional[str] = None) -> None:
    """Long-running worker entry point; safe to run as a separate process."""
    worker_id = worker_id or f"{socket.gethostname()}-{os.getpid()}"
    logger.info("investigation worker started", extra={"worker_id": worker_id})
    while True:
        db = SessionLocal()
        try:
            claimed = claim_next_job_with_lease(db, worker_id)
            if claimed:
                job_id, lease_token = claimed
                process_job(db, job_id, worker_id=worker_id, lease_token=lease_token)
            else:
                time.sleep(poll_seconds)
        except Exception:
            db.rollback()
            logger.exception("investigation worker loop failed")
            time.sleep(poll_seconds)
        finally:
            db.close()
