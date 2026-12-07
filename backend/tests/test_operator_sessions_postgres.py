"""Real PostgreSQL, multi-process tests for OIDC sessions and assertion replay."""

import multiprocessing as mp
import os
import secrets
import time
from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.models.domain import ConsumedOperatorAssertion, OperatorIdentity, OperatorSession
from app.services.operator_sessions import (
    _hash,
    consume_assertion_jti,
    create_session,
    revoke_session,
    update_operator,
    utcnow,
    validate_session,
)

PG_URL = os.getenv("CAIRA_TEST_POSTGRES_URL")
REQUIRE_POSTGRES = os.getenv("CAIRA_REQUIRE_POSTGRES_TESTS") == "1"
if REQUIRE_POSTGRES and not PG_URL:
    raise RuntimeError("CAIRA_REQUIRE_POSTGRES_TESTS=1 requires CAIRA_TEST_POSTGRES_URL")
if PG_URL and not PG_URL.startswith(("postgresql://", "postgresql+psycopg://")):
    raise RuntimeError("PostgreSQL authentication tests require a PostgreSQL URL, not SQLite")

pytestmark = pytest.mark.skipif(not PG_URL, reason="CAIRA_TEST_POSTGRES_URL is not configured")
ISSUER = "https://idp.integration.invalid"


@pytest.fixture(scope="module")
def pg_engine():
    engine = create_engine(PG_URL, pool_pre_ping=True)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def _factory(url):
    engine = create_engine(url, pool_pre_ping=True)
    return engine, sessionmaker(bind=engine, expire_on_commit=False)


def _seed(db, *, subject=None, role="analyst"):
    subject = subject or f"operator-{uuid4().hex}"
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    result = create_session(
        db, session_token=token, csrf_token=csrf, issuer=ISSUER,
        subject=subject, role=role, name=subject,
    )
    return token, csrf, result["sub"]


def _child_validate(url, token, csrf, barrier, queue):
    engine, Session = _factory(url)
    try:
        db = Session()
        try:
            barrier.wait(timeout=20)
            session = validate_session(db, session_token=token, csrf_token=csrf)
            queue.put((True, session is not None))
        finally:
            db.close()
    except BaseException as exc:
        queue.put((False, repr(exc)))
        raise
    finally:
        engine.dispose()


def _child_consume_jti(url, jti, expires_at, session_hash, operator_id, role, barrier, queue):
    engine, Session = _factory(url)
    try:
        db = Session()
        try:
            barrier.wait(timeout=20)
            result = consume_assertion_jti(
                jti, expires_at, db_session=db, session_id_hash=session_hash,
                operator_id=operator_id, role=role,
            )
            queue.put((True, result))
        finally:
            db.close()
    except BaseException as exc:
        queue.put((False, repr(exc)))
        raise
    finally:
        engine.dispose()


def _child_validate_and_pause(url, token, csrf, locked, release, queue):
    engine, Session = _factory(url)
    try:
        db = Session()
        def pause_commit(_session):
            locked.set()
            if not release.wait(timeout=20):
                raise TimeoutError("test did not release the validation transaction")
        event.listen(db, "before_commit", pause_commit)
        try:
            result = validate_session(db, session_token=token, csrf_token=csrf)
            queue.put((True, result is not None))
        finally:
            db.close()
    except BaseException as exc:
        queue.put((False, repr(exc)))
        raise
    finally:
        engine.dispose()


def _child_revoke(url, token, csrf, started, pid_queue, queue):
    engine, Session = _factory(url)
    try:
        db = Session()
        try:
            pid_queue.put(db.execute(text("SELECT pg_backend_pid()")).scalar_one())
            started.set()
            result = revoke_session(
                db, token, csrf_token=csrf, revoked_by="pg-admin", reason="concurrency test",
            )
            queue.put((True, result))
        finally:
            db.close()
    except BaseException as exc:
        queue.put((False, repr(exc)))
        raise
    finally:
        engine.dispose()


def _child_update_role(url, operator_id, role, active, barrier, queue):
    engine, Session = _factory(url)
    try:
        db = Session()
        try:
            barrier.wait(timeout=20)
            result = update_operator(
                db, operator_id=operator_id, updated_by="pg-admin", role=role, active=active,
            )
            queue.put((True, result))
        finally:
            db.close()
    except BaseException as exc:
        queue.put((False, repr(exc)))
        raise
    finally:
        engine.dispose()


def _child_login(url, subject, token, csrf, barrier, queue):
    engine, Session = _factory(url)
    try:
        db = Session()
        try:
            barrier.wait(timeout=20)
            result = create_session(
                db, session_token=token, csrf_token=csrf, issuer=ISSUER,
                subject=subject, role="tier2", name=subject,
            )
            queue.put((True, result["role"]))
        finally:
            db.close()
    except BaseException as exc:
        queue.put((False, repr(exc)))
        raise
    finally:
        engine.dispose()


def _run(context, target, args, count=1, timeout=30):
    queue = context.Queue()
    processes = [context.Process(target=target, args=(*arg, queue)) for arg in args]
    for process in processes:
        process.start()
    results = []
    try:
        for _ in range(count):
            results.append(queue.get(timeout=timeout))
        for process in processes:
            process.join(timeout=timeout)
            assert not process.is_alive(), f"worker process {process.pid} timed out"
            assert process.exitcode == 0
    finally:
        for process in processes:
            if process.is_alive():
                process.terminate()
                process.join(timeout=5)
    errors = [value for ok, value in results if not ok]
    assert not errors, errors
    return [value for _ok, value in results]


def test_session_registry_persists_hashes_not_raw_cookie_or_csrf(pg_engine):
    Session = sessionmaker(bind=pg_engine, expire_on_commit=False)
    db = Session()
    token, csrf, operator_id = _seed(db)
    row = db.query(OperatorSession).filter_by(session_id_hash=_hash(token)).one()
    assert row.session_id_hash == _hash(token)
    assert row.csrf_hash == _hash(csrf)
    assert token not in row.session_id_hash
    assert csrf not in row.csrf_hash
    assert row.operator_id == operator_id
    db.close()


def test_concurrent_validation_of_one_session_succeeds_on_independent_processes(pg_engine):
    Session = sessionmaker(bind=pg_engine, expire_on_commit=False)
    db = Session()
    token, csrf, _operator_id = _seed(db)
    db.close()

    context = mp.get_context("spawn")
    count = 5
    barrier = context.Barrier(count)
    results = _run(
        context, _child_validate,
        [(PG_URL, token, csrf, barrier) for _ in range(count)], count=count,
    )
    assert results == [True] * count


def test_concurrent_consumption_of_session_bound_assertion_jti_is_exactly_once(pg_engine):
    Session = sessionmaker(bind=pg_engine, expire_on_commit=False)
    db = Session()
    token, csrf, operator_id = _seed(db)
    session_hash = _hash(token)
    db.close()

    context = mp.get_context("spawn")
    count = 8
    barrier = context.Barrier(count)
    jti = f"shared-jti-{uuid4().hex}"
    results = _run(
        context, _child_consume_jti,
        [(PG_URL, jti, int(time.time()) + 60, session_hash, operator_id, "analyst", barrier)
         for _ in range(count)],
        count=count,
    )
    assert results.count(True) == 1
    assert results.count(False) == count - 1
    assert db.query(ConsumedOperatorAssertion).filter_by(jti_hash=_hash(jti)).count() == 1
    assert revoke_session(db, token, csrf_token=csrf, revoked_by="test", reason="revoke")
    assert not consume_assertion_jti(
        f"revoked-session-{uuid4().hex}", int(time.time()) + 60, db_session=db,
        session_id_hash=session_hash, operator_id=operator_id, role="analyst",
    )


def test_revocation_serializes_with_validation_and_invalidates_other_instances(pg_engine):
    Session = sessionmaker(bind=pg_engine, expire_on_commit=False)
    db = Session()
    token, csrf, _operator_id = _seed(db)
    db.close()

    context = mp.get_context("spawn")
    locked = context.Event()
    release = context.Event()
    validation_queue = context.Queue()
    validator = context.Process(
        target=_child_validate_and_pause,
        args=(PG_URL, token, csrf, locked, release, validation_queue),
    )
    validator.start()
    assert locked.wait(timeout=20), "validator did not acquire the session row lock"

    revoke_started = context.Event()
    revoke_pid_queue = context.Queue()
    revoke_queue = context.Queue()
    revoker = context.Process(
        target=_child_revoke,
        args=(PG_URL, token, csrf, revoke_started, revoke_pid_queue, revoke_queue),
    )
    revoker.start()
    assert revoke_started.wait(timeout=10)
    revoke_pid = revoke_pid_queue.get(timeout=10)
    deadline = time.monotonic() + 10
    blocked_on_lock = False
    while time.monotonic() < deadline:
        with pg_engine.connect() as connection:
            blocked_on_lock = connection.execute(
                text("SELECT wait_event_type = 'Lock' FROM pg_stat_activity WHERE pid = :pid"),
                {"pid": revoke_pid},
            ).scalar_one_or_none() is True
        if blocked_on_lock:
            break
        time.sleep(0.05)
    assert blocked_on_lock, "revoker never appeared blocked on a PostgreSQL lock"
    release.set()

    validation_result = validation_queue.get(timeout=20)
    revoke_result = revoke_queue.get(timeout=20)
    validator.join(timeout=20)
    revoker.join(timeout=20)
    assert validator.exitcode == 0 and revoker.exitcode == 0
    assert validation_result == (True, True)
    assert revoke_result == (True, True)

    db = Session()
    try:
        assert validate_session(db, session_token=token, csrf_token=csrf) is None
    finally:
        db.close()


def test_admin_role_change_and_deprovisioning_invalidate_sessions_across_processes(pg_engine):
    Session = sessionmaker(bind=pg_engine, expire_on_commit=False)
    db = Session()
    token, csrf, operator_id = _seed(db)
    db.close()

    context = mp.get_context("spawn")
    queue = context.Queue()
    updater = context.Process(
        target=_child_update_role,
        args=(PG_URL, operator_id, "tier2", None, context.Barrier(1), queue),
    )
    updater.start()
    result = queue.get(timeout=20)
    updater.join(timeout=20)
    assert updater.exitcode == 0 and result[0]

    db = Session()
    try:
        assert validate_session(db, session_token=token, csrf_token=csrf) is None
        assert not consume_assertion_jti(
            f"role-revoked-{uuid4().hex}", int(time.time()) + 60, db_session=db,
            session_id_hash=_hash(token), operator_id=operator_id, role="analyst",
        )
        new_token, new_csrf, _ = _seed(db, subject=operator_id.split("|", 1)[1], role="tier2")
    finally:
        db.close()

    queue = context.Queue()
    deprovision = context.Process(
        target=_child_update_role,
        args=(PG_URL, operator_id, None, False, context.Barrier(1), queue),
    )
    deprovision.start()
    result = queue.get(timeout=20)
    deprovision.join(timeout=20)
    assert deprovision.exitcode == 0 and result[0]

    db = Session()
    try:
        assert validate_session(db, session_token=new_token, csrf_token=new_csrf) is None
        assert not consume_assertion_jti(
            f"deprovisioned-{uuid4().hex}", int(time.time()) + 60, db_session=db,
            session_id_hash=_hash(new_token), operator_id=operator_id, role="tier2",
        )
    finally:
        db.close()


def test_expired_and_revoked_sessions_stay_unusable_across_instances(pg_engine):
    Session = sessionmaker(bind=pg_engine, expire_on_commit=False)
    db = Session()
    expired_token, expired_csrf, _ = _seed(db)
    revoked_token, revoked_csrf, _ = _seed(db)
    expired_row = db.query(OperatorSession).filter_by(session_id_hash=_hash(expired_token)).one()
    expired_row.absolute_expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert revoke_session(db, revoked_token, csrf_token=revoked_csrf, revoked_by="pg-admin", reason="test")
    db.close()

    context = mp.get_context("spawn")
    count = 2
    barrier = context.Barrier(count)
    results = _run(
        context, _child_validate,
        [(PG_URL, expired_token, expired_csrf, barrier),
         (PG_URL, revoked_token, revoked_csrf, barrier)],
        count=count,
    )
    assert results == [False, False]


def test_concurrent_login_and_role_update_leave_no_stale_active_session(pg_engine):
    Session = sessionmaker(bind=pg_engine, expire_on_commit=False)
    db = Session()
    _token, _csrf, operator_id = _seed(db, role="analyst")
    subject = operator_id.split("|", 1)[1]
    db.close()

    context = mp.get_context("spawn")
    barrier = context.Barrier(2)
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    queue = context.Queue()
    login = context.Process(
        target=_child_login,
        args=(PG_URL, subject, token, csrf, barrier, queue),
    )
    role_update = context.Process(
        target=_child_update_role,
        args=(PG_URL, operator_id, "admin", None, barrier, queue),
    )
    login.start()
    role_update.start()
    results = [queue.get(timeout=30), queue.get(timeout=30)]
    login.join(timeout=30)
    role_update.join(timeout=30)
    assert login.exitcode == 0 and role_update.exitcode == 0
    assert all(ok for ok, _value in results), results
    assert "tier2" in [value for _ok, value in results]
    assert any(isinstance(value, dict) and value["role"] == "admin" for _ok, value in results)

    db = Session()
    try:
        identity = db.query(OperatorIdentity).filter_by(operator_id=operator_id).one()
        active = db.query(OperatorSession).filter_by(operator_id=operator_id, revoked_at=None).all()
        assert all(row.role == identity.role for row in active)
        for row in active:
            session_token = token if row.session_id_hash == _hash(token) else None
            if session_token:
                assert validate_session(db, session_token=token, csrf_token=csrf)["role"] == identity.role
    finally:
        db.close()


def test_failed_session_insert_rolls_back_operator_and_duplicate_jti_is_safe(pg_engine):
    Session = sessionmaker(bind=pg_engine, expire_on_commit=False)
    db = Session()
    token, csrf, _ = _seed(db, subject=f"collision-{uuid4().hex}")
    with pytest.raises(IntegrityError):
        create_session(
            db, session_token=token, csrf_token=secrets.token_urlsafe(32),
            issuer=ISSUER, subject="should-rollback", role="analyst", name="Rollback",
        )
    assert db.query(OperatorIdentity).filter_by(subject="should-rollback").count() == 0
    assert validate_session(db, session_token=token, csrf_token=csrf) is not None

    jti = f"rollback-jti-{uuid4().hex}"
    assert consume_assertion_jti(jti, int(time.time()) + 60, db_session=db)
    assert not consume_assertion_jti(jti, int(time.time()) + 60, db_session=db)
    assert db.query(ConsumedOperatorAssertion).filter_by(jti_hash=_hash(jti)).count() == 1
    db.close()
