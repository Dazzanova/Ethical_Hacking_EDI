"""Runtime verification for asynchronous investigation submission and artifacts."""

import json
import pytest

from app.models.domain import (
    AlertRecord, ToolCall, Evidence, DecisionRecord, AuditTrailRow, InvestigationJob,
)
from app.services.investigation_test_seam import run_deterministic_investigation


@pytest.fixture
def setup_test_alert(test_db):
    alert = AlertRecord(
        alert_id="test-alert-001",
        type="TEST_ALERT",
        severity="HIGH",
        status="INGESTED",
        source_ip="192.168.1.100",
        destination_ip="10.0.0.1",
        target_asset="test-server",
        user="testuser",
        raw_payload=json.dumps({"test": True}),
    )
    test_db.add(alert)
    test_db.commit()
    test_db.refresh(alert)
    return alert


def submit_and_run(client, db, alert_id="test-alert-001"):
    """Assert the 202 contract, then drive the durable worker deterministically."""
    response = client.post(
        f"/api/incidents/{alert_id}/investigate",
        json={"scoring_method": "WEIGHTED_TRUST"},
        headers={"Idempotency-Key": f"test-{alert_id}"},
    )
    assert response.status_code == 202, response.text
    queued = response.json()
    assert queued["status"] == "QUEUED"
    assert queued["job_id"]
    assert queued["alert_id"] == alert_id

    def deterministic_pipeline(session, requested_alert_id, scoring_method="WEIGHTED_TRUST", **_kwargs):
        return run_deterministic_investigation(
            session, requested_alert_id, scoring_method,
            investigation_job_id=_kwargs.get("investigation_job_id"),
            worker_id=_kwargs.get("worker_id"),
            lease_token=_kwargs.get("lease_token"),
        )

    from app.services.investigation_jobs import process_job
    process_job(db, queued["job_id"], pipeline=deterministic_pipeline)
    state_response = client.get(queued["status_url"])
    assert state_response.status_code == 200
    state = state_response.json()
    assert state["status"] == "SUCCEEDED"
    assert state["result"] is not None
    return queued, state


class TestAsyncInvestigationAPI:
    def test_returns_accepted_and_durable_status_and_result(self, test_client_with_deterministic_investigation, test_db, setup_test_alert):
        queued, state = submit_and_run(test_client_with_deterministic_investigation, test_db)
        assert queued["status_url"].endswith(queued["job_id"])
        assert state["result"]["confidence"] > 0
        result = test_client_with_deterministic_investigation.get(queued["result_url"])
        assert result.status_code == 200
        assert result.json()["status"] == "SUCCEEDED"
        assert result.json()["result"]["decision"]["id"] > 0

    def test_worker_persists_toolcalls_and_provenance(self, test_client_with_deterministic_investigation, test_db, setup_test_alert):
        queued, _ = submit_and_run(test_client_with_deterministic_investigation, test_db)
        tool_calls = test_db.query(ToolCall).filter(ToolCall.alert_id == queued["alert_id"]).all()
        assert len(tool_calls) == 3
        assert all(not row.is_evaluation and row.evaluation_run_id is None for row in tool_calls)
        expected = {"log_lookup": 15.5, "threat_intel_lookup": 22.3, "asset_criticality_lookup": 18.7}
        assert {row.tool_name: row.execution_time_ms for row in tool_calls} == expected
        assert all(row.tool_name in expected for row in tool_calls)
        assert all(row.input_query and row.output_result and row.timestamp for row in tool_calls)
        assert all(row.investigation_job_id == queued["job_id"] for row in tool_calls)

    def test_worker_persists_evidence_decision_and_audit(self, test_client_with_deterministic_investigation, test_db, setup_test_alert):
        queued, state = submit_and_run(test_client_with_deterministic_investigation, test_db)
        alert_id = queued["alert_id"]
        evidence = test_db.query(Evidence).filter(Evidence.alert_id == alert_id).all()
        assert len(evidence) == 3
        assert {row.tool_name for row in evidence} == {row.tool_name for row in test_db.query(ToolCall).filter(ToolCall.alert_id == alert_id).all()}
        assert {row.tool_name for row in evidence} <= {
            "log_lookup", "threat_intel_lookup", "asset_criticality_lookup",
        }
        assert all(not row.is_evaluation and row.evaluation_run_id is None for row in evidence)
        assert all(row.investigation_job_id == queued["job_id"] for row in evidence)
        decision = test_db.query(DecisionRecord).filter(DecisionRecord.alert_id == alert_id).first()
        audit = test_db.query(AuditTrailRow).filter(
            AuditTrailRow.alert_id == alert_id,
            AuditTrailRow.investigation_job_id == queued["job_id"],
            AuditTrailRow.event_type == "DECISION_FINALIZED",
        ).one()
        # The deterministic evidence set computes 0.7056, which is in the
        # uncertain band. The seam must not hardcode a stronger decision.
        assert decision and decision.classification == "UNCERTAIN" and decision.action == "ESCALATE"
        assert audit and audit.decision_id == decision.id
        assert decision.investigation_job_id == queued["job_id"]
        assert audit.investigation_job_id == queued["job_id"]
        assert state["result"]["decision"]["id"] == decision.id
        assert state["result"]["audit_id"] == audit.audit_id

    def test_status_is_idempotent_for_same_key_and_active_alert(self, test_client_with_deterministic_investigation, test_db, setup_test_alert):
        client = test_client_with_deterministic_investigation
        headers = {"Idempotency-Key": "same-request"}
        first = client.post("/api/incidents/test-alert-001/investigate", json={}, headers=headers)
        second = client.post("/api/incidents/test-alert-001/investigate", json={}, headers=headers)
        assert first.status_code == second.status_code == 202
        assert first.json()["job_id"] == second.json()["job_id"]
        assert test_db.query(InvestigationJob).count() == 1

    def test_missing_alert_returns_404_and_evaluation_alerts_stay_out_of_queue(self, test_client_with_deterministic_investigation, test_db):
        response = test_client_with_deterministic_investigation.post("/api/incidents/missing/investigate", json={})
        assert response.status_code == 404
        evaluation_alert = AlertRecord(
            alert_id="evaluation-only", type="TEST", severity="LOW", source_ip="192.0.2.2",
            target_asset="eval-host", user="test", is_evaluation=True,
        )
        test_db.add(evaluation_alert)
        test_db.commit()
        blocked = test_client_with_deterministic_investigation.post(
            "/api/incidents/evaluation-only/investigate", json={},
        )
        assert blocked.status_code == 409
        assert "Evaluation alerts" in blocked.json()["detail"]
        assert test_db.query(InvestigationJob).count() == 0


class TestDeterministicInvestigation:
    def test_run_deterministic_investigation_directly(self, test_db, setup_test_alert):
        result = run_deterministic_investigation(test_db, "test-alert-001")
        assert {"confidence", "decision", "evidence", "audit", "tool_calls"} <= set(result)
        assert len(result["tool_calls"]) == 3
        assert len(result["evidence"]) == 3
        assert test_db.query(ToolCall).filter(ToolCall.alert_id == "test-alert-001").count() == 3

    def test_direct_deterministic_run_is_operational(self, test_db, setup_test_alert):
        result = run_deterministic_investigation(test_db, "test-alert-001")
        for row in result["tool_calls"] + result["evidence"]:
            assert row.is_evaluation is False
            assert row.evaluation_run_id is None
        assert result["decision"].is_evaluation is False
        assert result["decision"].evaluation_run_id is None
        assert result["audit"].is_evaluation is False
        assert result["audit"].evaluation_run_id is None
