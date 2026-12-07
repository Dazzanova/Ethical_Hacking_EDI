"""Containment-candidate workflow tests (option D).

A candidate is a human-approved containment path for severe endpoint
techniques that would otherwise only escalate. It must never be created for a
benign or already-malicious decision, must never auto-contain, and must keep
evaluation candidates out of the operational queue.
"""

import base64
import hashlib
import hmac
import json
import time
import uuid

import pytest

from app.models.domain import (
    ActionExecution,
    AlertRecord,
    AuditTrailRow,
    ContainmentCandidate,
    DecisionRecord,
    Evaluation,
)
from app.services.action_policy import (
    evaluate_action,
    evaluate_candidate_isolation,
)
from app.services.containment_candidates import (
    approve_candidate,
    list_candidates,
    maybe_create_candidate,
    reject_candidate,
)


def _alert(db, alert_id="ALT-CAND-1", is_evaluation=False, run_id=None):
    alert = AlertRecord(
        alert_id=alert_id,
        type="External Host Telemetry",
        severity="HIGH",
        source_ip="198.51.100.7",
        target_asset="FIN-SERVER-01",
        user="alice",
        raw_payload=json.dumps(
            {"high_severity_techniques": ["lsass_memory_dump"]}
        ),
        status="INGESTED",
        is_evaluation=is_evaluation,
        evaluation_run_id=run_id,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def _decision(
    db,
    alert,
    confidence=0.5,
    classification="UNCERTAIN",
    action="ESCALATE",
    is_evaluation=False,
    run_id=None,
):
    decision = DecisionRecord(
        alert_id=alert.alert_id,
        confidence=confidence,
        llm_reported_confidence=confidence,
        classification=classification,
        action=action,
        decision_reason="test decision",
        is_evaluation=is_evaluation,
        evaluation_run_id=run_id,
    )
    db.add(decision)
    db.commit()
    db.refresh(decision)
    return decision


def test_candidate_created_for_severe_uncertain(test_db):
    alert = _alert(test_db)
    decision = _decision(test_db, alert)
    candidate = maybe_create_candidate(
        test_db, alert, decision, ["lsass_memory_dump"]
    )
    assert candidate is not None
    assert candidate.status == "PENDING"
    assert candidate.alert_id == alert.alert_id
    assert candidate.decision_id == decision.id
    assert json.loads(candidate.techniques) == ["lsass_memory_dump"]


@pytest.mark.parametrize(
    "classification,techniques",
    [
        ("BENIGN", ["lsass_memory_dump"]),
        ("MALICIOUS", ["lsass_memory_dump"]),
        ("UNCERTAIN", []),
        ("BENIGN", []),
    ],
)
def test_candidate_not_created_outside_eligibility(test_db, classification, techniques):
    alert = _alert(test_db, alert_id=f"ALT-{classification}-{len(techniques)}")
    decision = _decision(test_db, alert, classification=classification)
    assert maybe_create_candidate(test_db, alert, decision, techniques) is None


def test_candidate_creation_is_idempotent(test_db):
    alert = _alert(test_db)
    decision = _decision(test_db, alert)
    first = maybe_create_candidate(test_db, alert, decision, ["lsass_memory_dump"])
    second = maybe_create_candidate(test_db, alert, decision, ["lsass_memory_dump"])
    assert first.candidate_id == second.candidate_id
    assert test_db.query(ContainmentCandidate).count() == 1


def test_evaluation_candidates_are_excluded_from_default_queue(test_db):
    operational_alert = _alert(test_db, alert_id="ALT-OPS")
    operational = maybe_create_candidate(
        test_db,
        operational_alert,
        _decision(test_db, operational_alert),
        ["lsass_memory_dump"],
    )
    eval_alert = _alert(test_db, alert_id="ALT-EVAL", is_evaluation=True, run_id="RUN-1")
    evaluation = maybe_create_candidate(
        test_db,
        eval_alert,
        _decision(test_db, eval_alert, is_evaluation=True, run_id="RUN-1"),
        ["lsass_memory_dump"],
    )
    assert operational is not None and evaluation is not None

    default = list_candidates(test_db)
    assert [row.candidate_id for row in default] == [operational.candidate_id]

    everything = list_candidates(test_db, include_evaluation=True)
    assert {row.candidate_id for row in everything} == {
        operational.candidate_id,
        evaluation.candidate_id,
    }


def test_candidate_override_authorizes_below_malicious_threshold():
    normal = evaluate_action("ISOLATE_HOST", 0.5, asset_criticality=0.3)
    assert normal["authorized"] is False

    override = evaluate_candidate_isolation(
        0.5, asset_criticality=0.3, approved_by="tier2@example.com"
    )
    assert override["authorized"] is True
    assert override["override"] is True
    assert override["required_confidence"] == pytest.approx(0.40)
    assert override["approved_by"] == "tier2@example.com"


def test_candidate_override_requires_approver():
    override = evaluate_candidate_isolation(0.5, asset_criticality=0.3)
    assert override["authorized"] is False
    assert "approval" in override["reason"].lower()


def test_approve_candidate_simulates_by_default(test_db, monkeypatch):
    monkeypatch.delenv("CAIRA_ALLOW_REAL_ACTIONS", raising=False)
    alert = _alert(test_db)
    candidate = maybe_create_candidate(
        test_db, alert, _decision(test_db, alert), ["lsass_memory_dump"]
    )

    result = approve_candidate(
        test_db, candidate.candidate_id, actor="tier2@example.com", role="tier2"
    )

    assert result["candidate"]["status"] == "APPROVED"
    assert result["action"]["status"] == "SIMULATED"
    assert result["action"]["approved_by"] == "tier2@example.com"
    assert test_db.query(ActionExecution).count() == 1
    assert test_db.query(AuditTrailRow).filter(
        AuditTrailRow.event_type == "CONTAINMENT_CANDIDATE_APPROVED"
    ).count() == 1


def test_reject_candidate_records_resolution(test_db):
    alert = _alert(test_db)
    candidate = maybe_create_candidate(
        test_db, alert, _decision(test_db, alert), ["lsass_memory_dump"]
    )

    result = reject_candidate(
        test_db,
        candidate.candidate_id,
        actor="tier2@example.com",
        role="tier2",
        note="Scheduled backup activity",
    )

    assert result["status"] == "REJECTED"
    assert result["resolved_by"] == "tier2@example.com"
    assert result["resolution_note"] == "Scheduled backup activity"
    assert test_db.query(ActionExecution).count() == 0
    assert test_db.query(AuditTrailRow).filter(
        AuditTrailRow.event_type == "CONTAINMENT_CANDIDATE_REJECTED"
    ).count() == 1


def test_approval_is_idempotent(test_db, monkeypatch):
    monkeypatch.delenv("CAIRA_ALLOW_REAL_ACTIONS", raising=False)
    alert = _alert(test_db)
    candidate = maybe_create_candidate(
        test_db, alert, _decision(test_db, alert), ["lsass_memory_dump"]
    )

    first = approve_candidate(
        test_db, candidate.candidate_id, actor="tier2@example.com", role="tier2"
    )
    second = approve_candidate(
        test_db, candidate.candidate_id, actor="tier2@example.com", role="tier2"
    )

    assert first["action"]["execution_id"] == second["action"]["execution_id"]
    assert second["duplicate"] is True
    assert test_db.query(ActionExecution).count() == 1


def test_admin_real_execution_uses_execute_path(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_ALLOW_REAL_ACTIONS", "true")
    alert = _alert(test_db)
    candidate = maybe_create_candidate(
        test_db, alert, _decision(test_db, alert), ["lsass_memory_dump"]
    )

    result = approve_candidate(
        test_db, candidate.candidate_id, actor="admin@example.com", role="admin"
    )

    assert result["action"]["mode"] == "EXECUTE"
    assert result["action"]["status"] in {"DRY_RUN", "EXECUTED"}


def test_approval_rejects_non_pending_candidate(test_db, monkeypatch):
    monkeypatch.delenv("CAIRA_ALLOW_REAL_ACTIONS", raising=False)
    alert = _alert(test_db)
    candidate = maybe_create_candidate(
        test_db, alert, _decision(test_db, alert), ["lsass_memory_dump"]
    )
    reject_candidate(
        test_db, candidate.candidate_id, actor="tier2@example.com", role="tier2"
    )
    with pytest.raises(ValueError):
        approve_candidate(
            test_db, candidate.candidate_id, actor="tier2@example.com", role="tier2"
        )


def test_evaluation_pipeline_creates_flagged_candidate(test_db):
    from app.services.evaluator import run_evaluation_harness
    from app.services.scenario_generator import persist_scenarios

    spec = {
        "scenario_id": "TEST-CAND-001",
        "name": "Uncertain severe window",
        "category": "Test",
        "expected_result": "BENIGN",
        "description": "Low-confidence window with a severe technique.",
        "configuration": {
            "alert_type": "External Host Telemetry",
            "source_ip": "10.9.9.9",
            "target_asset": "TEST-ASSET",
            "evidence_manipulation": "Explicit Telemetry",
            "telemetry": {
                "suspicious_events": 0,
                "intel_state": "absent",
                "intel_confidence": 0.0,
                "asset_criticality": 0.2,
                "asset_role": "standard",
                "high_severity_techniques": ["lsass_memory_dump"],
            },
        },
    }
    rows = persist_scenarios(test_db, [spec])
    result = run_evaluation_harness(
        test_db, agent_type="TEST-CAND", scenarios=rows
    )
    assert result["evaluation_records"][0].predicted_class == "UNCERTAIN"

    candidate = test_db.query(ContainmentCandidate).one()
    assert candidate.is_evaluation is True
    assert candidate.evaluation_run_id
    assert list_candidates(test_db) == []


def test_api_analyst_can_list_but_not_approve(test_db):
    alert = _alert(test_db)
    candidate = maybe_create_candidate(
        test_db, alert, _decision(test_db, alert), ["lsass_memory_dump"]
    )
    from fastapi.testclient import TestClient
    from app.database import get_db
    from app.main import app

    def override_get_db():
        return test_db

    app.dependency_overrides[get_db] = override_get_db
    try:
        client = TestClient(app)
        headers = {"X-Actor": "analyst@example.com", "X-Role": "analyst"}
        listed = client.get("/api/containment-candidates", headers=headers)
        assert listed.status_code == 200
        assert [row["candidate_id"] for row in listed.json()] == [
            candidate.candidate_id
        ]

        denied = client.post(
            f"/api/containment-candidates/{candidate.candidate_id}/approve",
            json={},
            headers=headers,
        )
        assert denied.status_code == 403
    finally:
        app.dependency_overrides.clear()


def _operator_assertion(secret: str, operator_id: str, role: str) -> str:
    now = int(time.time())
    encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b"=").decode()
    header = encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = encode(json.dumps({
        "iss": "caira-web-bff", "aud": "caira-api", "sub": operator_id,
        "operator_id": operator_id, "role": role, "name": operator_id,
        "iat": now, "exp": now + 60, "jti": uuid.uuid4().hex,
    }).encode())
    body = f"{header}.{payload}"
    signature = encode(hmac.new(secret.encode(), body.encode(), hashlib.sha256).digest())
    return f"{body}.{signature}"


def test_api_tier2_approves_candidate(test_db, monkeypatch):
    monkeypatch.delenv("CAIRA_ALLOW_REAL_ACTIONS", raising=False)
    secret = "test-operator-assertion-secret-is-long-enough"
    monkeypatch.setenv("CAIRA_OPERATOR_ASSERTION_SECRET", secret)
    alert = _alert(test_db)
    decision = _decision(test_db, alert)
    decision.cited_evidence = json.dumps(["EVIDENCE-AUTH-1"])
    test_db.commit()
    candidate = maybe_create_candidate(
        test_db, alert, decision, ["lsass_memory_dump"]
    )
    candidate.initiator_id = "https://idp.example|original-initiator"
    test_db.commit()
    from fastapi.testclient import TestClient
    from app.database import get_db
    from app.main import app

    def override_get_db():
        return test_db

    app.dependency_overrides[get_db] = override_get_db
    try:
        client = TestClient(app)
        response = client.post(
            f"/api/containment-candidates/{candidate.candidate_id}/approve",
            json={},
            headers={"X-Operator-Assertion": _operator_assertion(
                secret, "https://idp.example|independent-tier2", "tier2"
            )},
        )
        assert response.status_code == 200
        body = response.json()
        assert body["candidate"]["status"] == "APPROVED"
        assert body["action"]["status"] == "SIMULATED"
        audit = test_db.query(AuditTrailRow).filter_by(
            alert_id=alert.alert_id, event_type="CONTAINMENT_CANDIDATE_APPROVED"
        ).one()
        content = json.loads(audit.event_content)
        assert content["initiator_id"] == "https://idp.example|original-initiator"
        assert content["approved_by"] == "https://idp.example|independent-tier2"
        assert content["approver_role"] == "tier2"
        assert content["target"] == alert.target_asset
        assert content["evidence_ids"] == ["EVIDENCE-AUTH-1"]
        assert content["confidence"] == candidate.confidence
        assert content["blast_radius"] == "Medium"
        execution = test_db.query(ActionExecution).filter_by(execution_id=candidate.execution_id).one()
        assert execution.executed_by == content["approved_by"]
        assert execution.approved_by_role == execution.executed_by_role == "tier2"
    finally:
        app.dependency_overrides.clear()

