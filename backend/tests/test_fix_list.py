"""
Regression tests for the prioritized fix list.

Each test targets a concrete defect identified during the repository review:
- undefined symbols in the API router
- response schemas that do not match their ORM models
- synthetic / non-deterministic evaluation harness
- metrics that trust fallback constants and ignore evaluation pollution
- seeding that silently runs the evaluation harness
- missing authentication on mutating endpoints
"""

import json

from app.models.domain import (
    AssetRecord,
    Evaluation,
    LogEntry,
    Scenario,
    ThreatIntelRecord,
)
from app.schemas.schemas import EvaluationResponse
from app.services.evaluator import run_evaluation_harness
from app.services.seeder import seed_database

def _scenario() -> Scenario:
    return Scenario(
        scenario_id="SCN-TEST-001",
        name="Test Scenario",
        description="desc",
        category="Test",
        expected_result="UNCERTAIN",
        configuration=json.dumps({"alert_type": "Test"}),
    )

def test_decisions_endpoint_returns_200(test_client):
    r = test_client.get("/api/decisions")
    assert r.status_code == 200
    assert isinstance(r.json(), list)

def test_scenario_response_matches_model(test_client, test_db):
    test_db.add(_scenario())
    test_db.commit()

    r = test_client.get("/api/scenarios")
    assert r.status_code == 200
    body = r.json()
    assert body[0]["scenario_id"] == "SCN-TEST-001"
    assert body[0]["category"] == "Test"
    assert body[0]["expected_result"] == "UNCERTAIN"
    assert "configuration" in body[0]

def test_evaluation_response_matches_model(test_db):
    ev = Evaluation(
        scenario_id="SCN-TEST-001",
        scenario_name="Test Scenario",
        agent_version="CAIRA-v1.0",
        confidence=0.8,
        predicted_class="MALICIOUS",
        expected_class="MALICIOUS",
        action="ISOLATE",
        egar=1.0,
    )
    test_db.add(ev)
    test_db.commit()

    parsed = EvaluationResponse.model_validate(ev)
    assert parsed.agent_version == "CAIRA-v1.0"
    assert parsed.predicted_class == "MALICIOUS"

def test_tool_endpoints_use_real_backing_tables(test_client, test_db):
    test_db.add(LogEntry(user="admin", event="failed_auth"))
    test_db.add(ThreatIntelRecord(ip="10.0.0.9", malicious=True, confidence=0.91))
    test_db.add(AssetRecord(user_or_asset="FIN-SERVER-01", role="finance", criticality=0.8))
    test_db.commit()

    r = test_client.post("/api/tools/log-lookup", params={"user": "admin"})
    assert r.status_code == 200
    assert r.json()["content"]["suspicious_events"] == ["failed_auth"]

    r = test_client.post("/api/tools/threat-intel", params={"ip": "10.0.0.9"})
    assert r.status_code == 200
    assert r.json()["content"]["malicious"] is True

    r = test_client.post(
        "/api/tools/asset-criticality", params={"user_or_asset": "FIN-SERVER-01"}
    )
    assert r.status_code == 200
    assert r.json()["content"]["criticality"] == 0.8

def test_metrics_do_not_use_fallback_constants(test_client, test_db):
    # Only an evaluation row exists; it must not leak into operational metrics.
    test_db.add(
        Evaluation(
            scenario_id="SCN-EVAL",
            scenario_name="Eval",
            agent_version="CAIRA-v1.0",
            confidence=0.9,
            predicted_class="MALICIOUS",
            expected_class="BENIGN",
            action="ISOLATE",
            egar=0.1,
            false_positive=True,
        )
    )
    test_db.commit()

    body = test_client.get("/api/metrics").json()
    # Evaluation rows must not leak into operational alert/evidence counts.
    assert body["statistics"]["total_alerts"] == 0
    # No hardcoded fallback distribution values (was 15/12/3).
    assert {t["name"]: t["value"] for t in body["distributions"]["trust_tiers"]} == {
        "Verified": 0,
        "Corroborated": 0,
        "Untrusted": 0,
    }

    # With no evaluation rows, metrics fall back to 0.0 — not the old 1.0 defaults.
    test_db.query(Evaluation).delete()
    test_db.commit()
    empty = test_client.get("/api/metrics").json()
    assert empty["statistics"]["false_positive_rate"] == 0.0
    assert empty["statistics"]["egar"] == 0.0

def test_evaluation_harness_is_deterministic(test_db):
    first = run_evaluation_harness(test_db, agent_type="CAIRA-v1.0")
    second = run_evaluation_harness(test_db, agent_type="CAIRA-v1.0")

    # Latency is measured, so only the decision outcomes must be reproducible.
    assert [r.predicted_class for r in first["evaluation_records"]] == [
        r.predicted_class for r in second["evaluation_records"]
    ]
    assert [r.action for r in first["evaluation_records"]] == [
        r.action for r in second["evaluation_records"]
    ]
    assert [round(r.confidence, 6) for r in first["evaluation_records"]] == [
        round(r.confidence, 6) for r in second["evaluation_records"]
    ]

def test_seed_database_does_not_run_evaluation_harness(test_db):
    seed_database(test_db)
    assert test_db.query(Evaluation).count() == 0
    # Demo alerts/scenarios are still seeded.
    assert test_db.query(Scenario).count() > 0
    # Telemetry backing tables are populated so the real tools return evidence.
    assert test_db.query(LogEntry).count() > 0
    assert test_db.query(ThreatIntelRecord).count() > 0
    assert test_db.query(AssetRecord).count() > 0

def test_audit_immutability_bypass_is_usable(test_db):
    from app.services.audit_immutability import (
        bypass_immutability_for_testing,
        protect_audit_immutability,
    )

    protect_audit_immutability()  # idempotent
    with bypass_immutability_for_testing(test_db):
        pass


def test_mutating_endpoint_requires_api_key_when_configured(test_client, monkeypatch):
    monkeypatch.setenv("CAIRA_API_KEY", "test-api-key")
    payload = {
        "type": "Phishing Attempt",
        "severity": "HIGH",
        "source_ip": "10.1.1.1",
        "target_asset": "HOST-1",
        "user": "j.doe",
        "description": "test",
    }

    denied = test_client.post("/api/alerts/ingest", json=payload)
    assert denied.status_code == 401

    allowed = test_client.post(
        "/api/alerts/ingest", json=payload, headers={"X-API-Key": "test-api-key"}
    )
    assert allowed.status_code == 201
