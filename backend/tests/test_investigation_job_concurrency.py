"""Concurrency and stale-worker regressions for durable investigation jobs.

These tests exercise lease ownership at every state-changing boundary. They use
real database sessions (including separate connections) rather than mocks.
"""

import threading
import time
from datetime import timedelta

import pytest

from app.database import SessionLocal
from app.models.domain import AlertRecord, DecisionRecord, InvestigationJob
from app.services.investigation_jobs import (
    InvestigationLeaseLost, claim_next_job, claim_next_job_with_lease, create_job,
    finalize_job_in_transaction, process_job, request_cancel, utcnow,
)
from app.services.investigation_test_seam import run_deterministic_investigation


def make_alert(db, alert_id="concurrency-alert"):
    row = AlertRecord(
        alert_id=alert_id, type="TEST", severity="HIGH", source_ip="192.0.2.10",
        target_asset="host-concurrency", user="analyst", status="INGESTED",
    )
    db.add(row)
    db.commit()
    return row


def deterministic_pipeline(db, alert_id, scoring_method="WEIGHTED_TRUST", investigation_job_id=None, **_kwargs):
    return run_deterministic_investigation(
        db, alert_id, scoring_method, investigation_job_id=investigation_job_id,
    )


def claim_as_another_worker(db, job, worker_id):
    """Expire the current lease and let a competing worker reclaim the job."""
    current = db.query(InvestigationJob).filter_by(job_id=job.job_id).one()
    current.lease_expires_at = utcnow() - timedelta(seconds=5)
    db.commit()
    return claim_next_job(db, worker_id, lease_seconds=60)


class TestStaleWorkerWrites:
    def test_stale_worker_cannot_commit_artifacts_after_reclaim(self, test_db):
        make_alert(test_db)
        job = create_job(test_db, "concurrency-alert", "WEIGHTED_TRUST", "analyst")
        assert claim_next_job(test_db, "worker-a", lease_seconds=1) == job.job_id
        assert claim_as_another_worker(test_db, job, "worker-b") == job.job_id

        # Worker A wakes up after B owns the job and tries to persist artifacts.
        process_job(test_db, job.job_id, pipeline=deterministic_pipeline, worker_id="worker-a")

        assert test_db.query(DecisionRecord).filter_by(investigation_job_id=job.job_id).count() == 0
        test_db.refresh(job)
        assert job.status == "RUNNING"
        assert job.lease_owner == "worker-b"

    def test_stale_worker_progress_and_failure_do_not_clobber_new_lease(self, test_db):
        make_alert(test_db)
        job = create_job(test_db, "concurrency-alert", "WEIGHTED_TRUST", "analyst")
        assert claim_next_job(test_db, "worker-a", lease_seconds=1) == job.job_id
        assert claim_as_another_worker(test_db, job, "worker-b") == job.job_id

        def stale_pipeline(_db, _alert_id, progress_callback=None, **_kwargs):
            # A stale callback must abort the pipeline instead of writing progress.
            progress_callback({"event": "stage", "stage": "STALE_WRITE", "progress": 55})
            raise AssertionError("stale worker continued past a progress callback")

        process_job(test_db, job.job_id, pipeline=stale_pipeline, worker_id="worker-a")

        test_db.refresh(job)
        assert job.status == "RUNNING"
        assert job.lease_owner == "worker-b"
        assert job.current_stage != "STALE_WRITE"
        assert job.error is None


class TestConcurrentClaims:
    def test_only_one_of_many_workers_claims_a_queued_job(self, test_db):
        make_alert(test_db)
        job = create_job(test_db, "concurrency-alert", "WEIGHTED_TRUST", "analyst")

        workers = 8
        barrier = threading.Barrier(workers)
        claimed: list[str | None] = []
        lock = threading.Lock()

        def contend(index: int) -> None:
            session = SessionLocal()
            try:
                barrier.wait(timeout=10)
                result = claim_next_job(session, f"contender-{index}", lease_seconds=60)
                with lock:
                    claimed.append(result)
            finally:
                session.close()

        threads = [threading.Thread(target=contend, args=(index,)) for index in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)

        assert claimed.count(job.job_id) == 1
        assert claimed.count(None) == workers - 1


class TestCancellationVersusCompletion:
    def test_committed_decision_wins_over_late_cancel_request(self, test_db):
        make_alert(test_db)
        job = create_job(test_db, "concurrency-alert", "WEIGHTED_TRUST", "analyst")
        assert claim_next_job(test_db, "worker", lease_seconds=60) == job.job_id

        def commit_then_cancel(db, alert_id, **kwargs):
            result = deterministic_pipeline(
                db, alert_id, investigation_job_id=kwargs.get("investigation_job_id"),
            )
            request_cancel(db, job)
            return result

        completed = process_job(test_db, job.job_id, pipeline=commit_then_cancel, worker_id="worker")

        assert completed.status == "SUCCEEDED"
        assert test_db.query(DecisionRecord).filter_by(investigation_job_id=job.job_id).count() == 1


class TestLeaseFencing:
    def test_failed_fence_rolls_back_artifacts_and_alert_status(self, test_db):
        make_alert(test_db)
        job = create_job(test_db, "concurrency-alert", "WEIGHTED_TRUST", "analyst")
        stale = claim_next_job_with_lease(test_db, "worker-a", lease_seconds=1)
        assert stale and stale[0] == job.job_id
        assert claim_as_another_worker(test_db, job, "worker-b") == job.job_id

        # Mirror InvestigationTransaction: write artifacts first, then fail the
        # lease fence at the end of the same transaction.
        from app.models.domain import Evidence
        from app.services.investigation_jobs import finalize_job_in_transaction

        row = test_db.query(AlertRecord).filter_by(alert_id="concurrency-alert").one()
        row.status = "INVESTIGATING"
        test_db.add(Evidence(
            evidence_id="EV-STALE-FENCE",
            alert_id="concurrency-alert",
            tool_name="stale",
            evidence_type="TEST",
            content="{}",
            evidence_score=0.1,
            trust_tier="UNTRUSTED",
            trust_weight=0.2,
            reason="stale worker artifact",
            investigation_job_id=job.job_id,
        ))
        test_db.flush()

        with pytest.raises(InvestigationLeaseLost):
            finalize_job_in_transaction(
                test_db, job.job_id, "worker-a", stale[1], {"confidence": 0.9},
            )
        test_db.rollback()

        assert test_db.query(Evidence).filter_by(
            investigation_job_id=job.job_id
        ).count() == 0
        test_db.refresh(job)
        assert job.status == "RUNNING"
        assert job.lease_owner == "worker-b"
        assert test_db.query(AlertRecord).filter_by(alert_id="concurrency-alert").one().status == "INGESTED"

    def test_expired_claim_with_committed_decision_reconciles_without_rerun(self, test_db):
        make_alert(test_db)
        job = create_job(test_db, "concurrency-alert", "WEIGHTED_TRUST", "analyst")
        assert claim_next_job(test_db, "worker-a", lease_seconds=1) == job.job_id

        # Simulate a crash after the artifact transaction committed but before
        # the job transition: artifacts exist, job is still RUNNING.
        run_deterministic_investigation(
            test_db, "concurrency-alert", investigation_job_id=job.job_id,
        )
        test_db.refresh(job)
        assert job.status == "RUNNING"
        job.lease_expires_at = utcnow() - timedelta(seconds=5)
        test_db.commit()

        assert claim_next_job(test_db, "recovery-worker") is None
        test_db.refresh(job)
        assert job.status == "SUCCEEDED"
        assert job.result is not None
        assert test_db.query(DecisionRecord).filter_by(investigation_job_id=job.job_id).count() == 1

    def test_superseded_lease_token_cannot_finalize_the_job(self, test_db):
        make_alert(test_db)
        job = create_job(test_db, "concurrency-alert", "WEIGHTED_TRUST", "analyst")
        claimed_a = claim_next_job_with_lease(test_db, "worker-a", lease_seconds=1)
        assert claimed_a and claimed_a[0] == job.job_id
        assert claim_as_another_worker(test_db, job, "worker-b") == job.job_id

        with pytest.raises(InvestigationLeaseLost):
            finalize_job_in_transaction(
                test_db, job.job_id, "worker-a", claimed_a[1],
                {"confidence": 0.9, "decision": {"id": 1}},
            )
        test_db.rollback()

        test_db.refresh(job)
        assert job.status == "RUNNING"
        assert job.lease_owner == "worker-b"
        assert job.lease_token != claimed_a[1]

    def test_heartbeat_renews_lease_during_long_provider_call(self, test_db):
        make_alert(test_db)
        job = create_job(test_db, "concurrency-alert", "WEIGHTED_TRUST", "analyst")
        claimed = claim_next_job_with_lease(test_db, "heartbeat-worker", lease_seconds=2)
        assert claimed and claimed[0] == job.job_id
        observed = {}

        def long_pipeline(db, alert_id, **kwargs):
            # No progress callbacks: only the background heartbeat can renew
            # the 2s lease while the "provider" call is in flight.
            time.sleep(3.2)
            other = SessionLocal()
            try:
                observed["competing_claim"] = claim_next_job(other, "competing-worker", lease_seconds=60)
            finally:
                other.close()
            return run_deterministic_investigation(
                db, alert_id,
                investigation_job_id=kwargs.get("investigation_job_id"),
                worker_id=kwargs.get("worker_id"),
                lease_token=kwargs.get("lease_token"),
            )

        completed = process_job(
            test_db, job.job_id, pipeline=long_pipeline,
            worker_id="heartbeat-worker", lease_token=claimed[1], lease_seconds=2,
        )

        assert observed["competing_claim"] is None
        assert completed.status == "SUCCEEDED"

    def test_non_main_thread_timeout_releases_lease_without_artifacts(self, test_db):
        make_alert(test_db)
        job = create_job(test_db, "concurrency-alert", "WEIGHTED_TRUST", "analyst")
        job.timeout_seconds = 1
        test_db.commit()
        claimed = claim_next_job_with_lease(test_db, "thread-worker", lease_seconds=30)
        assert claimed and claimed[0] == job.job_id
        outcome = {}

        def slow_pipeline(*_args, **_kwargs):
            time.sleep(3)

        def run() -> None:
            session = SessionLocal()
            try:
                outcome["job"] = process_job(
                    session, job.job_id, pipeline=slow_pipeline,
                    worker_id="thread-worker", lease_token=claimed[1], lease_seconds=30,
                )
            finally:
                session.close()

        thread = threading.Thread(target=run)
        thread.start()
        thread.join(timeout=15)

        assert not thread.is_alive()
        test_db.refresh(job)
        assert job.status in ("QUEUED", "FAILED")
        assert job.status != "SUCCEEDED"
        assert test_db.query(DecisionRecord).filter_by(investigation_job_id=job.job_id).count() == 0
