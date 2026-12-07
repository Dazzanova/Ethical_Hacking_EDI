"""Multi-process PostgreSQL concurrency tests for durable investigation jobs.

These tests are opt-in because they need a real PostgreSQL server:

    CAIRA_TEST_POSTGRES_URL=postgresql+psycopg://user:pass@host/db \\
        python -m pytest tests/test_investigation_jobs_postgres.py -q

They are not run against SQLite; SQLite cannot prove row-level lease behaviour.
"""

import multiprocessing as mp
import os
from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models.domain import (
    AlertRecord, DecisionRecord, Evidence, InvestigationJob, ToolCall,
)
from app.services.investigation_jobs import (
    InvestigationLeaseLost, claim_next_job_with_lease, create_job,
    finalize_job_in_transaction, utcnow,
)
from app.services.investigation_test_seam import run_deterministic_investigation

PG_URL = os.getenv("CAIRA_TEST_POSTGRES_URL")
REQUIRE_POSTGRES = os.getenv("CAIRA_REQUIRE_POSTGRES_TESTS") == "1"

if not PG_URL and REQUIRE_POSTGRES:
    raise RuntimeError(
        "CAIRA_REQUIRE_POSTGRES_TESTS=1 but CAIRA_TEST_POSTGRES_URL is not set; "
        "PostgreSQL concurrency tests must not be skipped in this job."
    )
if PG_URL and not PG_URL.startswith(("postgresql://", "postgresql+psycopg://")):
    raise RuntimeError("PostgreSQL concurrency tests require a PostgreSQL URL, not SQLite")

pytestmark = pytest.mark.skipif(
    not PG_URL,
    reason="CAIRA_TEST_POSTGRES_URL is not configured",
)


@pytest.fixture(scope="module")
def pg_engine():
    engine = create_engine(PG_URL, pool_pre_ping=True)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def _session_factory(url):
    engine = create_engine(url, pool_pre_ping=True)
    return engine, sessionmaker(bind=engine)


def _create_job(db, alert_id, max_attempts=3):
    db.add(AlertRecord(
        alert_id=alert_id, type="TEST", severity="HIGH", source_ip="192.0.2.20",
        target_asset="host-pg", user="analyst", status="INGESTED",
    ))
    db.commit()
    return create_job(db, alert_id, "WEIGHTED_TRUST", "analyst")


def _child_claim(url, barrier, index, queue):
    engine, Session = _session_factory(url)
    try:
        db = Session()
        try:
            barrier.wait(timeout=20)
            claimed = claim_next_job_with_lease(db, f"pg-worker-{index}", lease_seconds=60)
            queue.put((index, claimed[0] if claimed else None))
        finally:
            db.close()
    finally:
        engine.dispose()


def _child_stale_finalize(url, alert_id, job_id, token, queue):
    engine, Session = _session_factory(url)
    try:
        db = Session()
        try:
            db.add(Evidence(
                evidence_id=f"EV-STALE-{uuid4().hex[:8]}",
                alert_id=alert_id,
                tool_name="stale",
                evidence_type="TEST",
                content="{}",
                evidence_score=0.1,
                trust_tier="UNTRUSTED",
                trust_weight=0.2,
                reason="stale worker artifact",
                investigation_job_id=job_id,
            ))
            db.flush()
            try:
                finalize_job_in_transaction(
                    db, job_id, "worker-a", token, {"confidence": 0.9},
                )
                db.commit()
                queue.put("committed")
            except InvestigationLeaseLost:
                db.rollback()
                queue.put("rejected")
        finally:
            db.close()
    finally:
        engine.dispose()


def _child_process_job(url, alert_id, job_id, worker_id, token, queue):
    engine, Session = _session_factory(url)
    try:
        db = Session()
        try:
            from app.services.investigation_jobs import process_job

            def pipeline(session, requested_alert_id, **kwargs):
                return run_deterministic_investigation(
                    session, requested_alert_id,
                    investigation_job_id=kwargs.get("investigation_job_id"),
                    worker_id=kwargs.get("worker_id"),
                    lease_token=kwargs.get("lease_token"),
                )

            job = process_job(
                db, job_id, pipeline=pipeline, worker_id=worker_id,
                lease_token=token, lease_seconds=60,
            )
            queue.put(job.status)
        finally:
            db.close()
    finally:
        engine.dispose()


def _run_children(context, target, args_list, count, timeout=30):
    queue = context.Queue()
    processes = [
        context.Process(target=target, args=(*args, queue))
        for args in args_list
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(timeout=timeout)
    results = [queue.get(timeout=5) for _ in range(count)]
    for process in processes:
        if process.is_alive():
            process.terminate()
    return results


class TestPostgresClaims:
    def test_multiprocess_claims_are_exclusive(self, pg_engine):
        Session = sessionmaker(bind=pg_engine)
        db = Session()
        try:
            alert_id = f"pg-claim-{uuid4().hex[:8]}"
            job = _create_job(db, alert_id)
            job_id = job.job_id
        finally:
            db.close()

        context = mp.get_context("spawn")
        workers = 6
        barrier = context.Barrier(workers)
        results = _run_children(
            context,
            _child_claim,
            [(PG_URL, barrier, i) for i in range(workers)],
            workers,
        )
        claimed_job_ids = [job_id for _index, job_id in results]
        assert claimed_job_ids.count(job_id) == 1
        assert claimed_job_ids.count(None) == workers - 1

    def test_expired_lease_is_reclaimed_by_exactly_one_process(self, pg_engine):
        Session = sessionmaker(bind=pg_engine)
        db = Session()
        try:
            alert_id = f"pg-reclaim-{uuid4().hex[:8]}"
            job = _create_job(db, alert_id)
            job_id = job.job_id
            claimed = claim_next_job_with_lease(db, "dead-process", lease_seconds=1)
            assert claimed and claimed[0] == job_id
            row = db.query(InvestigationJob).filter_by(job_id=job_id).one()
            row.lease_expires_at = utcnow() - timedelta(seconds=5)
            db.commit()
        finally:
            db.close()

        context = mp.get_context("spawn")
        workers = 5
        barrier = context.Barrier(workers)
        results = _run_children(
            context,
            _child_claim,
            [(PG_URL, barrier, i) for i in range(workers)],
            workers,
        )
        claimed_job_ids = [job_id for _index, job_id in results]
        assert claimed_job_ids.count(job_id) == 1
        assert claimed_job_ids.count(None) == workers - 1


class TestPostgresFencing:
    def test_stale_token_rolls_back_artifacts_after_reclaim(self, pg_engine):
        Session = sessionmaker(bind=pg_engine)
        db = Session()
        try:
            alert_id = f"pg-fence-{uuid4().hex[:8]}"
            job = _create_job(db, alert_id)
            stale = claim_next_job_with_lease(db, "worker-a", lease_seconds=1)
            assert stale and stale[0] == job.job_id
            row = db.query(InvestigationJob).filter_by(job_id=job.job_id).one()
            row.lease_expires_at = utcnow() - timedelta(seconds=5)
            db.commit()
            current = claim_next_job_with_lease(db, "worker-b", lease_seconds=60)
            assert current and current[0] == job.job_id
        finally:
            db.close()

        context = mp.get_context("spawn")
        queue = context.Queue()
        process = context.Process(
            target=_child_stale_finalize,
            args=(PG_URL, alert_id, job.job_id, stale[1], queue),
        )
        process.start()
        process.join(timeout=30)
        assert queue.get(timeout=5) == "rejected"

        db = Session()
        try:
            assert db.query(DecisionRecord).filter_by(investigation_job_id=job.job_id).count() == 0
            assert db.query(Evidence).filter_by(investigation_job_id=job.job_id).count() == 0
            row = db.query(InvestigationJob).filter_by(job_id=job.job_id).one()
            assert row.status == "RUNNING"
            assert row.lease_owner == "worker-b"
        finally:
            db.close()

    def test_crash_after_artifact_commit_reconciles_without_rerun(self, pg_engine):
        Session = sessionmaker(bind=pg_engine)
        db = Session()
        try:
            alert_id = f"pg-crash-{uuid4().hex[:8]}"
            job = _create_job(db, alert_id)
            job_id = job.job_id
            claimed = claim_next_job_with_lease(db, "crashed-worker", lease_seconds=60)
            assert claimed and claimed[0] == job_id

            # Simulate a process that committed artifacts but died before the
            # terminal job transition and heartbeat acknowledgement.
            run_deterministic_investigation(db, alert_id, investigation_job_id=job_id)
            row = db.query(InvestigationJob).filter_by(job_id=job_id).one()
            assert row.status == "RUNNING"
            assert db.query(DecisionRecord).filter_by(investigation_job_id=job_id).count() == 1
            row.lease_expires_at = utcnow() - timedelta(seconds=5)
            db.commit()
        finally:
            db.close()

        context = mp.get_context("spawn")
        barrier = context.Barrier(1)
        results = _run_children(
            context, _child_claim, [(PG_URL, barrier, 0)], 1,
        )
        assert results[0][1] is None

        db = Session()
        try:
            row = db.query(InvestigationJob).filter_by(job_id=job_id).one()
            assert row.status == "SUCCEEDED"
            assert row.result is not None
            assert db.query(DecisionRecord).filter_by(investigation_job_id=job_id).count() == 1
            assert db.query(Evidence).filter_by(investigation_job_id=job_id).count() == 3
            assert db.query(ToolCall).filter_by(investigation_job_id=job_id).count() == 3
        finally:
            db.close()

    def test_current_worker_completes_while_stale_worker_is_rejected(self, pg_engine):
        Session = sessionmaker(bind=pg_engine)
        db = Session()
        try:
            alert_id = f"pg-double-{uuid4().hex[:8]}"
            job = _create_job(db, alert_id)
            stale = claim_next_job_with_lease(db, "worker-a", lease_seconds=1)
            assert stale and stale[0] == job.job_id
            row = db.query(InvestigationJob).filter_by(job_id=job.job_id).one()
            row.lease_expires_at = utcnow() - timedelta(seconds=5)
            db.commit()
            current = claim_next_job_with_lease(db, "worker-b", lease_seconds=60)
            assert current and current[0] == job.job_id
        finally:
            db.close()

        context = mp.get_context("spawn")
        queue = context.Queue()
        processes = [
            context.Process(
                target=_child_process_job,
                args=(PG_URL, alert_id, job.job_id, "worker-a", stale[1], queue),
            ),
            context.Process(
                target=_child_process_job,
                args=(PG_URL, alert_id, job.job_id, "worker-b", current[1], queue),
            ),
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=45)
        statuses = [queue.get(timeout=5) for _ in processes]
        assert "SUCCEEDED" in statuses

        db = Session()
        try:
            assert db.query(DecisionRecord).filter_by(investigation_job_id=job.job_id).count() == 1
            assert db.query(Evidence).filter_by(investigation_job_id=job.job_id).count() == 3
            assert db.query(ToolCall).filter_by(investigation_job_id=job.job_id).count() == 3
            row = db.query(InvestigationJob).filter_by(job_id=job.job_id).one()
            assert row.status == "SUCCEEDED"
        finally:
            db.close()
