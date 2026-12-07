"""Failure, lease recovery, cancellation and idempotency tests for job workers."""

import json
import time
from datetime import timedelta

import pytest

from app.models.domain import AlertRecord, DecisionRecord, Evidence, InvestigationJob
from app.services.investigation_jobs import (
    InvestigationCancelled, claim_next_job, create_job, process_job, request_cancel, utcnow,
)
from app.services.investigation_test_seam import run_deterministic_investigation


def alert(db, alert_id="job-alert"):
    row = AlertRecord(
        alert_id=alert_id, type="TEST", severity="HIGH", source_ip="192.0.2.1",
        target_asset="host-1", user="analyst", status="INGESTED",
    )
    db.add(row)
    db.commit()
    return row


def deterministic_pipeline(db, alert_id, scoring_method="WEIGHTED_TRUST", investigation_job_id=None, worker_id=None, lease_token=None, **_kwargs):
    return run_deterministic_investigation(
        db, alert_id, scoring_method, investigation_job_id=investigation_job_id,
        worker_id=worker_id, lease_token=lease_token,
    )


def test_failed_attempt_retries_then_succeeds_without_duplicate_artifacts(test_db):
    alert(test_db)
    job = create_job(test_db, "job-alert", "WEIGHTED_TRUST", "analyst")
    assert claim_next_job(test_db, "worker-1") == job.job_id
    calls = {"count": 0}

    def fail_once(*_args, **_kwargs):
        calls["count"] += 1
        raise RuntimeError("temporary provider failure")

    failed = process_job(test_db, job.job_id, pipeline=fail_once, worker_id="worker-1")
    assert failed.status == "QUEUED"
    assert "temporary provider failure" in failed.error
    failed.next_retry_at = utcnow() - timedelta(seconds=1)
    test_db.commit()
    assert claim_next_job(test_db, "worker-2") == job.job_id
    completed = process_job(test_db, job.job_id, pipeline=deterministic_pipeline, worker_id="worker-2")

    assert completed.status == "SUCCEEDED"
    assert completed.attempt == 2
    assert test_db.query(DecisionRecord).filter_by(investigation_job_id=job.job_id).count() == 1
    assert test_db.query(Evidence).filter_by(investigation_job_id=job.job_id).count() == 3
    assert calls["count"] == 1


def test_retry_exhaustion_marks_job_failed(test_db):
    alert(test_db)
    job = create_job(test_db, "job-alert", "WEIGHTED_TRUST", "analyst")
    job.max_attempts = 1
    test_db.commit()
    assert claim_next_job(test_db, "worker") == job.job_id
    result = process_job(test_db, job.job_id, pipeline=lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("nope")), worker_id="worker")
    assert result.status == "FAILED"
    assert result.finished_at is not None


def test_expired_lease_is_reclaimed_after_worker_restart(test_db):
    alert(test_db)
    job = create_job(test_db, "job-alert", "WEIGHTED_TRUST", "analyst")
    job.status = "RUNNING"
    job.attempt = 1
    job.lease_owner = "dead-worker"
    job.lease_expires_at = utcnow() - timedelta(seconds=2)
    test_db.commit()

    claimed = claim_next_job(test_db, "replacement-worker")
    assert claimed == job.job_id
    test_db.refresh(job)
    assert job.status == "RUNNING"
    assert job.lease_owner == "replacement-worker"
    assert job.attempt == 2


def test_crash_after_artifact_commit_reconciles_without_rerunning_artifacts(test_db):
    alert(test_db)
    job = create_job(test_db, "job-alert", "WEIGHTED_TRUST", "analyst")
    assert claim_next_job(test_db, "worker") == job.job_id

    def commit_then_crash(db, alert_id, scoring_method="WEIGHTED_TRUST", investigation_job_id=None, **_kwargs):
        deterministic_pipeline(db, alert_id, scoring_method, investigation_job_id=investigation_job_id)
        raise RuntimeError("worker died before acknowledgement")

    completed = process_job(test_db, job.job_id, pipeline=commit_then_crash, worker_id="worker")
    assert completed.status == "SUCCEEDED"
    assert test_db.query(DecisionRecord).filter_by(investigation_job_id=job.job_id).count() == 1
    assert test_db.query(Evidence).filter_by(investigation_job_id=job.job_id).count() == 3


def test_queued_and_running_cancellation(test_db):
    alert(test_db)
    queued = create_job(test_db, "job-alert", "WEIGHTED_TRUST", "analyst")
    assert request_cancel(test_db, queued).status == "CANCELLED"
    assert claim_next_job(test_db, "worker") is None

    alert(test_db, "running-alert")
    running = create_job(test_db, "running-alert", "WEIGHTED_TRUST", "analyst")
    assert claim_next_job(test_db, "worker") == running.job_id
    request_cancel(test_db, running)

    def cancellation_boundary(db, alert_id, scoring_method="WEIGHTED_TRUST", progress_callback=None, **_kwargs):
        progress_callback({"event": "stage", "stage": "AGENT_REASONING", "progress": 10})

    cancelled = process_job(test_db, running.job_id, pipeline=cancellation_boundary, worker_id="worker")
    assert cancelled.status == "CANCELLED"
    assert test_db.query(DecisionRecord).filter_by(investigation_job_id=running.job_id).count() == 0


def test_hard_timeout_marks_exhausted_job_failed(test_db):
    alert(test_db)
    job = create_job(test_db, "job-alert", "WEIGHTED_TRUST", "analyst")
    job.max_attempts = 1
    job.timeout_seconds = 1
    test_db.commit()
    assert claim_next_job(test_db, "worker") == job.job_id

    def slow_pipeline(*_args, **_kwargs):
        time.sleep(2)

    result = process_job(test_db, job.job_id, pipeline=slow_pipeline, worker_id="worker")
    assert result.status == "FAILED"
    assert "deadline" in result.error.lower()


def test_idempotency_key_remains_bound_after_terminal_state_and_active_reuse(test_db):
    alert(test_db)
    job = create_job(test_db, "job-alert", "WEIGHTED_TRUST", "analyst")
    assert create_job(test_db, "job-alert", "WEIGHTED_TRUST", "analyst", "request-key").job_id == job.job_id
    request_cancel(test_db, job)
    assert create_job(test_db, "job-alert", "WEIGHTED_TRUST", "analyst", "request-key").job_id == job.job_id
    with pytest.raises(ValueError, match="another alert"):
        alert(test_db, "other-alert")
        create_job(test_db, "other-alert", "WEIGHTED_TRUST", "analyst", "request-key")


def test_partial_evidence_is_deduplicated_across_retry_callbacks(test_db):
    alert(test_db)
    job = create_job(test_db, "job-alert", "WEIGHTED_TRUST", "analyst")
    assert claim_next_job(test_db, "worker") == job.job_id
    evidence = {"source_tool": "log_lookup_tool", "evidence_id": "same-id", "content": {"n": 1}}

    def first_attempt(_db, _alert_id, progress_callback=None, **_kwargs):
        progress_callback({"event": "tool_succeeded", "tool": "log_lookup_tool", "evidence": evidence})
        progress_callback({"event": "tool_succeeded", "tool": "log_lookup_tool", "evidence": evidence})
        raise RuntimeError("retry after evidence")

    process_job(test_db, job.job_id, pipeline=first_attempt, worker_id="worker")
    test_db.refresh(job)
    partial = json.loads(job.partial_evidence)
    assert len(partial) == 1
    assert partial[0]["evidence_id"] == "same-id"
