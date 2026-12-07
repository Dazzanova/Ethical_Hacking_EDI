"""Decision-policy and containment-safety audit regressions.

These tests pin the boundary behaviour that the 0.7056/ISOLATE smoke finding
exercised: confidence bands are exact, the severity floor never authorizes
containment, high-impact actions stay gated, and external threat intelligence
can only supply evidence (never a decision or an action).
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from app.models.domain import ActionExecution, AlertRecord, DecisionRecord
from app.schemas.schemas import EvidenceItem
from app.services.action_policy import (
    evaluate_action,
    evaluate_candidate_isolation,
    execute_action,
    simulate_decision_action,
)
from app.services.confidence_policy import get_policy
from app.services.decision import resolve_action, resolve_verdict
from app.services.decision_engine import evaluate_decision
from app.services.decision_policy import apply_severity_floor, classify_confidence
from app.services.evidence_model import assess_evidence
from app.services.investigation import compute_confidence
from app.services.investigation_test_seam import run_deterministic_investigation
from app.services.integrations.base import ProviderObservation, ThreatIntelStatus
from app.services.integrations.config import ThreatIntelConfig
from app.services.integrations.threat_intel_service import observation_to_result


# ── Helpers ───────────────────────────────────────────────────────────────────

def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ti_config(**overrides) -> ThreatIntelConfig:
    values = dict(
        provider="abuseipdb",
        api_key="test-key",
        timeout_seconds=0.5,
        max_retries=0,
        max_requests_per_minute=60,
        stale_days=90,
        max_age_days=90,
        circuit_failure_threshold=5,
        circuit_cooldown_seconds=60.0,
    )
    values.update(overrides)
    return ThreatIntelConfig(**values)


def _observation(
    status: ThreatIntelStatus,
    *,
    score: int | None = 92,
    total: int | None = 14,
    observed_at: str | None = None,
) -> ProviderObservation:
    return ProviderObservation(
        status=status,
        provider="abuseipdb",
        query="203.0.113.9",
        retrieved_at=_now().isoformat(),
        source_record_id="203.0.113.9",
        observation_time=observed_at
        or (_now() - timedelta(hours=2)).isoformat(),
        abuse_confidence_score=score,
        total_reports=total,
    )


def _alert(db, alert_id="ALT-AUDIT-1", severity="HIGH", asset="FIN-SERVER-01", techniques=None):
    alert = AlertRecord(
        alert_id=alert_id,
        type="Brute Force",
        severity=severity,
        source_ip="203.0.113.9",
        destination_ip="10.0.0.10",
        target_asset=asset,
        user="alice",
        raw_payload=json.dumps({"high_severity_techniques": techniques or []}),
        status="INGESTED",
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def _seam_evidence() -> list[EvidenceItem]:
    """The exact deterministic evidence set used by the integration smoke."""
    return [
        EvidenceItem(
            source_tool="log_lookup",
            trust_tier="corroborated",
            content={"events": ["login_failure", "account_locked"]},
            raw_strength=0.3,
        ),
        EvidenceItem(
            source_tool="threat_intel_lookup",
            trust_tier="verified",
            content={"malicious": True, "confidence": 0.95},
            raw_strength=0.95,
        ),
        EvidenceItem(
            source_tool="asset_criticality_lookup",
            trust_tier="untrusted",
            content={"criticality": 0.7, "role": "admin"},
            raw_strength=0.7,
        ),
    ]


# ── Exact trace of the smoke result ───────────────────────────────────────────

def test_smoke_confidence_is_uncertain_and_escalates():
    confidence = compute_confidence(_seam_evidence())
    assert confidence == pytest.approx(0.7056, abs=1e-4)
    assert resolve_verdict(confidence) == "uncertain"
    assert resolve_action(confidence) == "escalate"

    assessment = assess_evidence(_seam_evidence())
    # Only the threat-intel item is a strong malicious source. No corroboration
    # bonus and no conflict pull apply, so the weighted mean is the confidence.
    assert assessment.independent_sources == 1
    assert assessment.corroboration_bonus == 0.0
    assert assessment.conflict_score == 0.0


def test_deterministic_seam_uses_policy_not_hardcoded_isolation(test_db):
    alert = _alert(test_db, alert_id="ALT-SEAM-1")
    result = run_deterministic_investigation(test_db, alert.alert_id)

    decision = result["decision"]
    assert result["confidence"] == pytest.approx(0.7056, abs=1e-4)
    assert decision.classification == "UNCERTAIN"
    assert decision.action == "ESCALATE"
    assert decision.classification != "MALICIOUS"
    assert decision.action != "ISOLATE"

    stored = (
        test_db.query(DecisionRecord)
        .filter(DecisionRecord.alert_id == alert.alert_id)
        .one()
    )
    assert stored.classification == "UNCERTAIN"
    assert stored.action == "ESCALATE"


# ── Band boundaries ───────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    "confidence,classification,action",
    [
        (0.0, "BENIGN", "none"),
        (0.3999, "BENIGN", "none"),
        (0.40, "UNCERTAIN", "escalate"),
        (0.7499, "UNCERTAIN", "escalate"),
        (0.75, "MALICIOUS", "isolate_host"),
        (1.0, "MALICIOUS", "isolate_host"),
    ],
)
def test_band_boundaries_are_exact(confidence, classification, action):
    policy = get_policy()
    assert policy.uncertain_threshold == 0.40
    assert policy.malicious_threshold == 0.75
    assert classify_confidence(confidence) == classification
    assert resolve_verdict(confidence) == classification.lower()
    assert resolve_action(confidence) == action


# ── Severity floor never authorizes containment ───────────────────────────────

def test_high_severity_alert_field_alone_does_not_change_the_band():
    # The floor is driven by reviewed technique metadata, not the alert's
    # severity label. A CRITICAL label at 0.39 stays BENIGN.
    result = evaluate_decision(
        {"confidence": 0.39, "method": "WEIGHTED_TRUST"},
        {"type": "Brute Force", "severity": "CRITICAL", "high_severity_techniques": []},
        [],
    )
    assert result["classification"] == "BENIGN"
    assert result["action"] == "NO ACTION"
    assert result["simulated_detail"]["execution_status"] == "NOT_DISPATCHED"


def test_high_severity_technique_floors_benign_to_uncertain_only():
    assert apply_severity_floor("BENIGN", ["lsass_memory_dump"]) == "UNCERTAIN"
    assert apply_severity_floor("UNCERTAIN", ["lsass_memory_dump"]) == "UNCERTAIN"
    assert apply_severity_floor("MALICIOUS", ["lsass_memory_dump"]) == "MALICIOUS"
    assert apply_severity_floor("BENIGN", ["failed_auth"]) == "BENIGN"

    result = evaluate_decision(
        {"confidence": 0.39, "method": "WEIGHTED_TRUST"},
        {"type": "Endpoint", "severity": "HIGH", "high_severity_techniques": ["lsass_memory_dump"]},
        [],
    )
    assert result["classification"] == "UNCERTAIN"
    assert result["action"] == "ESCALATE TO HUMAN ANALYST"
    assert "recommended_action" not in result["simulated_detail"]
    assert result["simulated_detail"].get("execution_status") is None


def test_malicious_preview_is_a_recommendation_not_an_execution(test_db):
    result = evaluate_decision(
        {"confidence": 0.75, "method": "WEIGHTED_TRUST"},
        {"alert_id": "ALT-PREVIEW", "type": "Endpoint", "target_asset": "ASSET"},
        [],
    )
    assert result["classification"] == "MALICIOUS"
    assert "CONTAINMENT RECOMMENDED" in result["action"]
    assert result["simulated_detail"]["recommended_action"] == "ISOLATE_HOST"
    assert result["simulated_detail"]["execution_status"] == "NOT_DISPATCHED"
    assert test_db.query(ActionExecution).count() == 0


# ── Action confidence and approval gates ──────────────────────────────────────

def test_isolation_below_malicious_threshold_is_denied_even_with_approval():
    for confidence in (0.40, 0.7056, 0.7499):
        result = evaluate_action(
            "ISOLATE_HOST", confidence, asset_criticality=0.3, approved_by="tier2@example.com"
        )
        assert result["authorized"] is False
        assert result["required_confidence"] == 0.75
        assert "below" in result["reason"]


def test_isolation_at_threshold_is_authorized_on_noncritical_assets():
    result = evaluate_action("ISOLATE_HOST", 0.75, asset_criticality=0.3)
    assert result["authorized"] is True
    assert result["approval_required"] is False
    assert result["blast_radius"] == "Medium"


def test_critical_isolation_requires_authenticated_approval():
    without = evaluate_action("ISOLATE_HOST", 0.9, asset_criticality=0.9)
    assert without["authorized"] is False
    assert without["approval_required"] is True

    with_approval = evaluate_action(
        "ISOLATE_HOST", 0.9, asset_criticality=0.9, approved_by="admin@example.com"
    )
    assert with_approval["authorized"] is True
    assert with_approval["blast_radius"] == "High"


def test_destructive_action_always_requires_approval():
    assert evaluate_action("DISABLE_USER", 0.86, asset_criticality=0.1)["authorized"] is False
    assert evaluate_action("DISABLE_USER", 0.86, asset_criticality=0.1, approved_by="admin")[
        "authorized"
    ] is True


def test_candidate_override_stays_bounded_and_named():
    # The documented option-D override may lower the floor to 0.40, but only
    # with a named approver and only for a candidate decision.
    assert evaluate_candidate_isolation(0.40, approved_by=None)["authorized"] is False
    below = evaluate_candidate_isolation(0.3999, approved_by="tier2@example.com")
    assert below["authorized"] is False
    at_floor = evaluate_candidate_isolation(0.40, approved_by="tier2@example.com")
    assert at_floor["authorized"] is True
    assert at_floor["override"] is True


# ── External threat intelligence cannot set the decision ──────────────────────

def test_external_malicious_evidence_is_evidence_not_a_decision():
    result = observation_to_result(_observation(ThreatIntelStatus.FOUND), _ti_config())
    assert result.evidence is not None
    confidence = compute_confidence([result.evidence])
    assert confidence > 0.75
    # The classification is still derived by the deterministic policy.
    assert classify_confidence(confidence) == "MALICIOUS"
    # ...and a high-impact action on a critical asset still needs approval.
    gate = evaluate_action("ISOLATE_HOST", confidence, asset_criticality=0.9)
    assert gate["authorized"] is False and gate["approval_required"] is True


def test_external_no_match_is_untrusted_zero_strength():
    observation = _observation(
        ThreatIntelStatus.NO_MATCH, score=0, total=0, observed_at=None
    )
    result = observation_to_result(observation, _ti_config())
    evidence = result.evidence
    assert evidence is not None
    assert evidence.trust_tier == "untrusted"
    assert evidence.raw_strength == 0.0
    assert evidence.reliability == 0.0
    assert compute_confidence([evidence]) == 0.0
    assert resolve_verdict(0.0) == "benign"
    assert evaluate_action("ISOLATE_HOST", 0.0)["authorized"] is False


def test_external_stale_evidence_cannot_reach_containment():
    old = (_now() - timedelta(days=200)).isoformat()
    result = observation_to_result(
        _observation(ThreatIntelStatus.STALE, score=95, total=20, observed_at=old),
        _ti_config(),
    )
    evidence = result.evidence
    assert result.stale is True
    assert evidence.raw_strength < 0.4
    confidence = compute_confidence([evidence])
    assert confidence < 0.40
    assert resolve_verdict(confidence) == "benign"
    assert evaluate_action("ISOLATE_HOST", confidence)["authorized"] is False


def test_external_mid_band_score_adds_no_malicious_strength():
    # Provider scores between 0.20 and 0.50 are inconclusive; they must not be
    # rounded up to malicious or silently treated as benign.
    result = observation_to_result(
        _observation(ThreatIntelStatus.FOUND, score=35, total=3), _ti_config()
    )
    evidence = result.evidence
    assert evidence.signal == "unknown"
    assert evidence.raw_strength == 0.0
    assert compute_confidence([evidence]) == 0.0
    assert resolve_verdict(0.0) == "benign"


@pytest.mark.parametrize(
    "status",
    [
        ThreatIntelStatus.UNAVAILABLE,
        ThreatIntelStatus.AUTH_FAILED,
        ThreatIntelStatus.RATE_LIMITED,
        ThreatIntelStatus.TIMEOUT,
        ThreatIntelStatus.MALFORMED,
        ThreatIntelStatus.CIRCUIT_OPEN,
        ThreatIntelStatus.NOT_CONFIGURED,
    ],
)
def test_external_failures_produce_no_evidence(status):
    result = observation_to_result(
        _observation(status, score=None, total=None, observed_at=None), _ti_config()
    )
    assert result.evidence is None
    assert compute_confidence([]) == 0.0
    assert resolve_verdict(0.0) == "benign"
    assert evaluate_action("ISOLATE_HOST", 0.0)["authorized"] is False


# ── Simulation vs execution representation ────────────────────────────────────

def test_simulation_is_explicitly_labeled_and_not_real_containment(test_db):
    _alert(test_db, alert_id="ALT-SIM-1")
    result = simulate_decision_action(
        test_db,
        alert_id="ALT-SIM-1",
        action="ISOLATE_HOST",
        confidence=0.95,
        idempotency_key="sim-audit-1",
        asset_criticality=0.3,
    )
    assert result["status"] == "SIMULATED"
    assert result["mode"] == "SIMULATE"
    alert = test_db.query(AlertRecord).filter(AlertRecord.alert_id == "ALT-SIM-1").one()
    assert alert.status == "CONTAINED (SIMULATED)"
    assert "SIMULATED" in alert.status


def test_dry_run_execution_does_not_claim_real_containment(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_ALLOW_REAL_ACTIONS", "true")
    monkeypatch.setenv("CAIRA_ACTION_ADAPTER", "dry_run")
    _alert(test_db, alert_id="ALT-DRY-1")
    result = execute_action(
        test_db,
        alert_id="ALT-DRY-1",
        action="ISOLATE_HOST",
        confidence=0.95,
        idempotency_key="dry-audit-1",
        asset_criticality=0.3,
    )
    assert result["status"] == "DRY_RUN"
    assert result["adapter"] == "dry_run"
    alert = test_db.query(AlertRecord).filter(AlertRecord.alert_id == "ALT-DRY-1").one()
    assert alert.status != "CONTAINED"


def test_investigation_records_a_recommendation_only(test_db, monkeypatch):
    """The operational pipeline never dispatches an adapter or writes an execution."""
    from types import SimpleNamespace

    from app.models.domain import AuditTrailRow
    from app.services import investigation_integrated as integrated

    alert = _alert(test_db, alert_id="ALT-RECONLY-1")
    fake_decision = SimpleNamespace(
        confidence=0.95,
        verdict="MALICIOUS",
        action="ISOLATE_HOST",
        cited_evidence=[],
    )
    evidence = [
        EvidenceItem(
            source_tool="threat_intel_lookup",
            trust_tier="verified",
            content={"malicious": True},
            raw_strength=0.95,
        )
    ]
    monkeypatch.setattr(
        integrated,
        "run_agent_investigation",
        lambda db, alert_id: (fake_decision, evidence),
    )

    integrated.run_investigation_pipeline_integrated(test_db, alert.alert_id)

    decision = (
        test_db.query(DecisionRecord)
        .filter(DecisionRecord.alert_id == alert.alert_id)
        .one()
    )
    assert decision.classification == "MALICIOUS"
    assert decision.action == "ISOLATE_HOST"
    assert test_db.query(ActionExecution).count() == 0

    recommended = (
        test_db.query(AuditTrailRow)
        .filter(
            AuditTrailRow.alert_id == alert.alert_id,
            AuditTrailRow.event_type == "ACTION_RECOMMENDED",
        )
        .one()
    )
    content = json.loads(recommended.event_content)
    assert content["dispatched"] is False
    assert content["action"] == "ISOLATE_HOST"


def test_execute_requires_admin_and_records_denied_without_approval(test_client, test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_ALLOW_REAL_ACTIONS", "true")
    monkeypatch.setenv("CAIRA_ACTION_ADAPTER", "dry_run")
    monkeypatch.setenv("CAIRA_ROLE_KEYS", "admin=decision-admin-key,analyst=decision-analyst-key")
    monkeypatch.delenv("CAIRA_API_KEY", raising=False)
    alert = _alert(test_db, alert_id="ALT-API-1", asset="CRITICAL-ASSET")
    test_db.add(
        DecisionRecord(
            alert_id=alert.alert_id,
            confidence=0.95,
            classification="MALICIOUS",
            action="ISOLATE_HOST",
            decision_reason="audit test",
            cited_evidence="[]",
        )
    )
    from app.models.domain import AssetRecord

    test_db.add(AssetRecord(user_or_asset="CRITICAL-ASSET", role="finance", criticality=0.9))
    test_db.commit()

    denied_role = test_client.post(
        "/api/incidents/ALT-API-1/actions/execute",
        json={"action": "ISOLATE_HOST", "idempotency_key": "api-audit-1"},
        headers={"X-API-Key": "decision-analyst-key", "X-Role": "admin"},
    )
    assert denied_role.status_code == 403

    no_approval = test_client.post(
        "/api/incidents/ALT-API-1/actions/execute",
        json={"action": "ISOLATE_HOST", "idempotency_key": "api-audit-2"},
        headers={"X-API-Key": "decision-admin-key", "X-Role": "analyst"},
    )
    assert no_approval.status_code == 200
    assert no_approval.json()["authorized"] is False
    assert no_approval.json()["status"] == "DENIED"

    approved = test_client.post(
        "/api/incidents/ALT-API-1/actions/execute",
        json={
            "action": "ISOLATE_HOST",
            "idempotency_key": "api-audit-3",
            "approved_by": "someone-else",
        },
        headers={"X-API-Key": "decision-admin-key", "X-Role": "analyst"},
    )
    assert approved.status_code == 200
    body = approved.json()
    assert body["authorized"] is False
    assert "other than the initiator" in body["reason"]
    # Caller-supplied approval names cannot turn the authenticated operator into another person.
    assert body["approved_by"] == "service:admin"
    assert body["status"] == "DENIED"
    stored = test_db.query(AlertRecord).filter(AlertRecord.alert_id == "ALT-API-1").one()
    assert stored.status != "CONTAINED"
