"""End-to-end integration smoke test for a running CAIRA Compose stack.

This is intentionally *not* part of the production worker. It drives the real
HTTP API for alert submission, job creation, status polling, result retrieval
and audit verification, then executes the queued job through the same claim /
process code path the standalone worker uses. Only the LLM reasoning step is
replaced with the deterministic investigation seam so the check needs no model
credentials and is reproducible in CI.

Run against a started stack::

    docker compose -f docker-compose.smoke.yml up --build \
        --abort-on-container-exit --exit-code-from smoke smoke

The script exits non-zero on the first failed assertion.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from uuid import uuid4

# Allow `python scripts/integration_smoke.py` from the backend root (and the
# Docker image WORKDIR) to import the application package.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

BASE_URL = os.getenv("CAIRA_SMOKE_BASE_URL", "http://localhost:8000").rstrip("/")

READY_TIMEOUT = float(os.getenv("CAIRA_SMOKE_READY_TIMEOUT", "120"))


def log(message: str) -> None:
    print(f"[smoke] {message}", flush=True)


def request(method: str, path: str, payload: dict | None = None, *, expect=(200,)) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    api_key = os.getenv("CAIRA_API_KEY", "")
    if api_key:
        headers["X-API-Key"] = api_key
    req = urllib.request.Request(f"{BASE_URL}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            body = response.read().decode() or "{}"
            status = response.status
    except urllib.error.HTTPError as exc:  # pragma: no cover - failure detail only
        body = exc.read().decode()
        raise SystemExit(f"HTTP {exc.code} {method} {path}: {body}") from exc
    if status not in expect:
        raise SystemExit(f"HTTP {status} {method} {path}: {body}")
    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"non-JSON response from {method} {path}: {body[:400]}") from exc


def wait_for_ready() -> None:
    deadline = time.time() + READY_TIMEOUT
    last = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{BASE_URL}/ready", timeout=5) as response:
                if response.status == 200:
                    log("backend ready")
                    return
        except Exception as exc:  # noqa: BLE001 - readiness retry
            last = exc
        time.sleep(2)
    raise SystemExit(f"backend did not become ready within {READY_TIMEOUT}s: {last}")


def deterministic_pipeline(db, alert_id, **kwargs):
    """Production pipeline signature with LLM reasoning replaced deterministically."""
    from app.services.investigation_test_seam import run_deterministic_investigation

    kwargs.pop("progress_callback", None)
    return run_deterministic_investigation(db, alert_id, **kwargs)


def execute_queued_job(job_id: str) -> str:
    """Run the job through the real worker claim/lease/process code path."""
    from app.database import SessionLocal
    from app.services.investigation_jobs import process_job, serialize_job

    worker_id = f"smoke-worker-{uuid4().hex[:6]}"
    db = SessionLocal()
    try:
        log(f"worker claiming job {job_id}")
        job = process_job(db, job_id, pipeline=deterministic_pipeline, worker_id=worker_id)
        payload = serialize_job(job)
        log(f"worker finished job with status {payload['status']}")
    finally:
        db.close()
    return job_id


def main() -> None:
    wait_for_ready()

    alert_id = f"SMOKE-{uuid4().hex[:10].upper()}"
    log(f"submitting alert {alert_id}")
    request(
        "POST",
        "/api/alerts/ingest",
        {
            "alert_id": alert_id,
            "type": "Brute Force Attack",
            "severity": "HIGH",
            "source_ip": "203.0.113.9",
            "target_asset": "FIN-SERVER-01",
            "user": "jdoe",
            "description": "Repeated failed authentication from an external host",
        },
        expect=(200, 201),
    )

    queued = request(
        "POST",
        f"/api/incidents/{alert_id}/investigate",
        {"scoring_method": "WEIGHTED_TRUST"},
        expect=(202,),
    )
    job_id = queued["job_id"]
    assert queued["status"] == "QUEUED", queued
    log(f"queued investigation {job_id}")

    executed = execute_queued_job(job_id)
    assert executed == job_id, (executed, job_id)

    deadline = time.time() + 30
    status_payload = {}
    while time.time() < deadline:
        status_payload = request("GET", f"/api/investigation-jobs/{job_id}")
        if status_payload["status"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            break
        time.sleep(0.5)
    assert status_payload.get("status") == "SUCCEEDED", status_payload
    assert status_payload.get("progress") == 100, status_payload
    log("polled job to SUCCEEDED")

    result = request("GET", f"/api/investigation-jobs/{job_id}/result")
    assert result["status"] == "SUCCEEDED", result
    assert result["result"], result
    confidence = float(result["result"]["confidence"])
    assert 0.0 <= confidence <= 1.0, result["result"]
    assert result["result"].get("decision"), result["result"]

    # The stored decision must match the deterministic policy for its own
    # confidence. This catches a seam or integration that fakes an action.
    from app.services.decision import resolve_action_for_classification
    from app.services.decision_policy import classify_confidence

    expected_classification = classify_confidence(confidence)
    expected_action = resolve_action_for_classification(expected_classification).upper()
    decision = result["result"]["decision"]
    assert decision.get("classification") == expected_classification, (
        decision,
        expected_classification,
    )
    assert str(decision.get("action", "")).upper() == expected_action, (
        decision,
        expected_action,
    )
    log(
        f"retrieved result: confidence={confidence} "
        f"classification={decision.get('classification')} action={decision.get('action')}"
    )

    audit = request("GET", f"/api/incidents/{alert_id}/audit")
    assert audit, "expected at least one audit record"
    verification = request("POST", "/api/audit/verify")
    assert verification.get("verified") is True, verification
    log(f"audit chain verified across {verification.get('total_records')} record(s)")

    log("PASS")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as exc:
        print(f"[smoke] FAILED: {exc}", file=sys.stderr)
        sys.exit(1)
