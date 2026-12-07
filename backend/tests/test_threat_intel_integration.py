"""Unit and contract tests for the external threat-intelligence integration."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.models.domain import ThreatIntelRecord
from app.services.evaluation_context import evaluation_run
from app.services.integrations.abuseipdb import AbuseIPDBProvider
from app.services.integrations.base import ProviderObservation, ThreatIntelStatus
from app.services.integrations.config import ThreatIntelConfig
from app.services.integrations.threat_intel_service import (
    observation_to_result,
    lookup_threat_intel,
    reset_provider_state,
    set_provider_override,
    threat_intel_health_snapshot,
)
from app.services.investigation import compute_confidence


ENV_VARS = [
    "CAIRA_THREAT_INTEL_PROVIDER",
    "CAIRA_ABUSEIPDB_API_KEY",
    "CAIRA_THREAT_INTEL_API_KEY",
    "CAIRA_THREAT_INTEL_BASE_URL",
    "CAIRA_THREAT_INTEL_TIMEOUT_SECONDS",
    "CAIRA_THREAT_INTEL_MAX_RETRIES",
    "CAIRA_THREAT_INTEL_MAX_REQUESTS_PER_MINUTE",
    "CAIRA_THREAT_INTEL_STALE_DAYS",
    "CAIRA_THREAT_INTEL_MAX_AGE_DAYS",
    "CAIRA_THREAT_INTEL_CIRCUIT_FAILURES",
    "CAIRA_THREAT_INTEL_CIRCUIT_COOLDOWN_SECONDS",
    "CAIRA_THREAT_INTEL_FALLBACK_TO_LOCAL",
]


@pytest.fixture(autouse=True)
def clean_integration(monkeypatch):
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    reset_provider_state()
    yield
    reset_provider_state()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _config(**overrides) -> ThreatIntelConfig:
    values = dict(
        provider="abuseipdb",
        api_key="test-key",
        timeout_seconds=0.5,
        max_retries=2,
        max_requests_per_minute=60,
        stale_days=90,
        max_age_days=90,
        circuit_failure_threshold=5,
        circuit_cooldown_seconds=60.0,
    )
    values.update(overrides)
    return ThreatIntelConfig(**values)


def _payload(**overrides):
    data = {
        "ipAddress": "203.0.113.9",
        "abuseConfidenceScore": 92,
        "totalReports": 14,
        "lastReportedAt": (_now() - timedelta(hours=4)).isoformat(),
        "isWhitelisted": False,
        "countryCode": "NL",
        "usageType": "Data Center/Web Hosting/Transit",
    }
    data.update(overrides)
    return {"data": data}


def _provider(handler, config=None, clock=None, sleep=None):
    clock = clock or (lambda: 1000.0)
    sleep = sleep or (lambda _seconds: None)
    return AbuseIPDBProvider(
        config or _config(),
        transport=httpx.MockTransport(handler),
        clock=clock,
        sleep=sleep,
    )


# ── Contract: success, empty, failures ────────────────────────────────────────

def test_success_maps_to_provenanced_evidence():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["key"] = request.headers.get("Key")
        seen["ip"] = request.url.params.get("ipAddress")
        seen["max_age"] = request.url.params.get("maxAgeInDays")
        return httpx.Response(200, json=_payload())

    observation = _provider(handler).lookup("203.0.113.9")
    assert observation.status is ThreatIntelStatus.FOUND
    assert seen == {"key": "test-key", "ip": "203.0.113.9", "max_age": "90"}

    result = observation_to_result(observation, _config())
    evidence = result.evidence
    assert evidence is not None
    assert evidence.signal == "malicious"
    assert evidence.trust_tier == "corroborated"
    assert evidence.raw_strength > 0.5
    assert evidence.source_id == "abuseipdb:203.0.113.9"
    assert evidence.independence_group == "external_threat_intel"
    assert evidence.content["provider"] == "abuseipdb"
    assert evidence.content["source_record_id"] == "203.0.113.9"
    assert evidence.content["query"] == "203.0.113.9"
    assert evidence.content["retrieved_at"]
    assert evidence.content["observation_time"]
    assert evidence.content["abuse_confidence_score"] == 92
    assert evidence.content["total_reports"] == 14
    assert evidence.content["stale"] is False

    tool_result = result.to_tool_result()
    assert tool_result["status"] == "FOUND"
    assert tool_result["provider"] == "abuseipdb"
    assert tool_result["source_record_id"] == "203.0.113.9"
    assert "source_id" in tool_result


def test_empty_result_is_no_match_not_benign():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=_payload(
                abuseConfidenceScore=0,
                totalReports=0,
                lastReportedAt=None,
                isWhitelisted=None,
            ),
        )

    observation = _provider(handler).lookup("203.0.113.9")
    assert observation.status is ThreatIntelStatus.NO_MATCH
    result = observation_to_result(observation, _config())
    evidence = result.evidence
    assert evidence is not None
    assert evidence.signal == "unknown"
    assert evidence.raw_strength == 0.0
    assert evidence.reliability == 0.0
    assert evidence.content["status"] == "NO_MATCH"


def test_unavailable_provider_retries_and_returns_no_evidence():
    calls = {"count": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(503, json={"errors": [{"detail": "down"}]})

    sleeps = []
    observation = _provider(handler, sleep=sleeps.append).lookup("203.0.113.9")
    assert observation.status is ThreatIntelStatus.UNAVAILABLE
    assert calls["count"] == 3  # initial attempt + 2 bounded retries
    assert sleeps == [0.25, 0.5]
    assert observation.error == "Provider is unavailable"

    result = observation_to_result(observation, _config())
    assert result.evidence is None


def test_auth_failure_does_not_retry_or_leak_key():
    calls = {"count": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(401, json={"errors": [{"detail": "bad key test-key"}]})

    observation = _provider(handler).lookup("203.0.113.9")
    assert observation.status is ThreatIntelStatus.AUTH_FAILED
    assert calls["count"] == 1
    assert "test-key" not in (observation.error or "")


def test_rate_limit_retries_then_reports_rate_limited():
    calls = {"count": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(429, headers={"Retry-After": "60"})

    observation = _provider(handler).lookup("203.0.113.9")
    assert observation.status is ThreatIntelStatus.RATE_LIMITED
    assert calls["count"] == 3
    assert observation.retryable is True


def test_malformed_response_is_rejected():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>not json</html>")

    observation = _provider(handler).lookup("203.0.113.9")
    assert observation.status is ThreatIntelStatus.MALFORMED
    assert observation.error == "Provider response was malformed"


def test_missing_data_object_is_malformed():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"errors": []})

    observation = _provider(handler).lookup("203.0.113.9")
    assert observation.status is ThreatIntelStatus.MALFORMED


def test_timeout_is_bounded_and_reported():
    calls = {"count": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        raise httpx.TimeoutException("slow provider")

    observation = _provider(handler).lookup("203.0.113.9")
    assert observation.status is ThreatIntelStatus.TIMEOUT
    assert calls["count"] == 3
    assert "timed out" in (observation.error or "")


def test_stale_evidence_keeps_signal_but_reduces_strength():
    old = _now() - timedelta(days=200)

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=_payload(
                abuseConfidenceScore=95,
                totalReports=20,
                lastReportedAt=old.isoformat(),
            ),
        )

    observation = _provider(handler).lookup("203.0.113.9")
    result = observation_to_result(observation, _config())
    evidence = result.evidence
    assert result.status is ThreatIntelStatus.STALE
    assert result.stale is True
    assert result.freshness_days >= 199
    assert evidence.signal == "malicious"
    assert evidence.raw_strength < 0.5
    assert evidence.reliability < 0.85
    assert evidence.content["status"] == "STALE"


# ── Rate limiting and circuit breaking ────────────────────────────────────────

def test_local_rate_limiter_blocks_without_calling_provider():
    now = [1000.0]
    calls = {"count": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(200, json=_payload())

    provider = _provider(handler, config=_config(max_requests_per_minute=2), clock=lambda: now[0])
    assert provider.lookup("203.0.113.9").status is ThreatIntelStatus.FOUND
    assert provider.lookup("203.0.113.9").status is ThreatIntelStatus.FOUND
    blocked = provider.lookup("203.0.113.9")
    assert blocked.status is ThreatIntelStatus.RATE_LIMITED
    assert calls["count"] == 2
    now[0] += 61
    assert provider.lookup("203.0.113.9").status is ThreatIntelStatus.FOUND


def test_circuit_opens_then_half_open_probe_recovers():
    now = [1000.0]
    calls = {"count": 0}
    fail = {"value": True}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        if fail["value"]:
            return httpx.Response(503)
        return httpx.Response(200, json=_payload())

    provider = _provider(
        handler,
        config=_config(
            max_retries=0,
            circuit_failure_threshold=2,
            circuit_cooldown_seconds=10,
        ),
        clock=lambda: now[0],
    )
    assert provider.lookup("203.0.113.9").status is ThreatIntelStatus.UNAVAILABLE
    assert provider.lookup("203.0.113.9").status is ThreatIntelStatus.UNAVAILABLE
    assert provider.health()["circuit"]["state"] == "open"
    assert provider.lookup("203.0.113.9").status is ThreatIntelStatus.CIRCUIT_OPEN
    assert calls["count"] == 2

    now[0] += 11
    fail["value"] = False
    assert provider.lookup("203.0.113.9").status is ThreatIntelStatus.FOUND
    assert provider.health()["circuit"]["state"] == "closed"


# ── Investigation integration safety ─────────────────────────────────────────

def test_default_provider_is_local_and_unchanged(test_db):
    test_db.add(ThreatIntelRecord(ip="10.9.9.9", malicious=True, confidence=0.91))
    test_db.commit()

    result = lookup_threat_intel(test_db, "10.9.9.9")
    assert result.status is ThreatIntelStatus.LOCAL
    assert result.provider == "local_sqlite"
    assert result.evidence is not None
    assert result.evidence.source_tool == "threat_intel_lookup"
    assert result.evidence.content["malicious"] is True


def test_evaluation_context_forces_local_provider(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_THREAT_INTEL_PROVIDER", "abuseipdb")
    monkeypatch.setenv("CAIRA_ABUSEIPDB_API_KEY", "test-key")
    reset_provider_state()
    test_db.add(ThreatIntelRecord(ip="10.9.9.9", malicious=False, confidence=0.1))
    test_db.commit()

    with evaluation_run():
        result = lookup_threat_intel(test_db, "10.9.9.9")
    assert result.status is ThreatIntelStatus.LOCAL
    assert result.provider == "local_sqlite"


def test_failure_result_has_no_evidence_and_cannot_raise_confidence(monkeypatch):
    monkeypatch.setenv("CAIRA_THREAT_INTEL_PROVIDER", "abuseipdb")
    monkeypatch.setenv("CAIRA_ABUSEIPDB_API_KEY", "test-key")
    reset_provider_state()

    class FailingProvider:
        name = "abuseipdb"

        def lookup(self, query):
            return ProviderObservation(
                status=ThreatIntelStatus.UNAVAILABLE,
                provider="abuseipdb",
                query=query,
                retrieved_at=_now().isoformat(),
                error="Provider is unavailable",
                retryable=True,
            )

        def health(self):
            return {"provider": "abuseipdb", "state": "open"}

    set_provider_override(FailingProvider())
    from app.services.integrations import threat_intel_service

    class _NoDb:
        pass

    result = threat_intel_service.lookup_threat_intel(_NoDb(), "203.0.113.9")
    assert result.status is ThreatIntelStatus.UNAVAILABLE
    assert result.evidence is None
    assert result.to_tool_result()["tool_completed"] is True

    # Attaching a failure adds no evidence, so confidence is unchanged.
    from app.schemas.schemas import EvidenceItem

    existing = [
        EvidenceItem(
            source_tool="log_lookup",
            trust_tier="corroborated",
            content={"suspicious_events": ["failed_auth"]},
            raw_strength=0.6,
            reliability=0.9,
            signal="malicious",
            independence_group="endpoint_logs",
        )
    ]
    before = compute_confidence(existing)
    after = compute_confidence(existing + [result.evidence] if result.evidence else existing)
    assert after == before


def test_no_match_evidence_does_not_change_confidence():
    from app.schemas.schemas import EvidenceItem

    observation = ProviderObservation(
        status=ThreatIntelStatus.NO_MATCH,
        provider="abuseipdb",
        query="203.0.113.9",
        retrieved_at=_now().isoformat(),
        source_record_id="203.0.113.9",
        abuse_confidence_score=0,
        total_reports=0,
    )
    no_match = observation_to_result(observation, _config()).evidence
    existing = [
        EvidenceItem(
            source_tool="log_lookup",
            trust_tier="corroborated",
            content={"suspicious_events": ["failed_auth"]},
            raw_strength=0.6,
            reliability=0.9,
            signal="malicious",
            independence_group="endpoint_logs",
        )
    ]
    assert compute_confidence(existing + [no_match]) == compute_confidence(existing)


def test_agent_counts_failed_external_tool_without_adding_evidence(monkeypatch):
    from app.agent import graph

    class FakeTool:
        def invoke(self, _args):
            return {
                "error": "Provider is unavailable",
                "status": "UNAVAILABLE",
                "provider": "abuseipdb",
                "tool_completed": True,
            }

    class FakeMessage:
        tool_calls = [
            {"name": "threat_intel_tool", "args": {"ip": "203.0.113.9"}, "id": "c1"}
        ]

    monkeypatch.setattr(graph, "threat_intel_tool", FakeTool())
    update = graph.execute_tool(
        {
            "messages": [FakeMessage()],
            "evidence_log": [],
            "unique_tools_called": [],
            "tool_call_count": 0,
        }
    )
    assert update["unique_tools_called"] == ["threat_intel_tool"]
    assert update["evidence_log"] == []


def test_health_snapshot_never_contains_api_key(monkeypatch):
    monkeypatch.setenv("CAIRA_THREAT_INTEL_PROVIDER", "abuseipdb")
    monkeypatch.setenv("CAIRA_ABUSEIPDB_API_KEY", "super-secret-key")
    reset_provider_state()
    snapshot = threat_intel_health_snapshot()
    serialized = json.dumps(snapshot)
    assert "super-secret-key" not in serialized
    assert snapshot["configured"] is True
    assert snapshot["provider"] == "abuseipdb"


def test_local_fallback_is_explicit_and_marked(test_db, monkeypatch):
    monkeypatch.setenv("CAIRA_THREAT_INTEL_PROVIDER", "abuseipdb")
    monkeypatch.setenv("CAIRA_ABUSEIPDB_API_KEY", "test-key")
    monkeypatch.setenv("CAIRA_THREAT_INTEL_FALLBACK_TO_LOCAL", "true")
    reset_provider_state()
    test_db.add(ThreatIntelRecord(ip="203.0.113.9", malicious=True, confidence=0.8))
    test_db.commit()

    class FailingProvider:
        name = "abuseipdb"

        def lookup(self, query):
            return ProviderObservation(
                status=ThreatIntelStatus.UNAVAILABLE,
                provider="abuseipdb",
                query=query,
                retrieved_at=_now().isoformat(),
                error="Provider is unavailable",
            )

        def health(self):
            return {}

    set_provider_override(FailingProvider())
    result = lookup_threat_intel(test_db, "203.0.113.9")
    assert result.status is ThreatIntelStatus.LOCAL_FALLBACK
    assert result.fallback_used is True
    assert result.evidence is not None
    assert result.evidence.content["fallback_used"] is True
    assert result.evidence.content["external_status"] == "UNAVAILABLE"


def test_health_endpoint_hides_credentials(test_client, monkeypatch):
    monkeypatch.setenv("CAIRA_THREAT_INTEL_PROVIDER", "abuseipdb")
    monkeypatch.setenv("CAIRA_ABUSEIPDB_API_KEY", "endpoint-secret-key")
    reset_provider_state()

    response = test_client.get("/api/integrations/threat-intel/health")
    assert response.status_code == 200
    assert "endpoint-secret-key" not in response.text
    body = response.json()
    assert body["provider"] == "abuseipdb"
    assert body["configured"] is True


def test_tool_endpoint_returns_503_without_fabricated_evidence(test_client, monkeypatch):
    monkeypatch.setenv("CAIRA_THREAT_INTEL_PROVIDER", "abuseipdb")
    monkeypatch.setenv("CAIRA_ABUSEIPDB_API_KEY", "test-key")
    reset_provider_state()

    class FailingProvider:
        name = "abuseipdb"

        def lookup(self, query):
            return ProviderObservation(
                status=ThreatIntelStatus.TIMEOUT,
                provider="abuseipdb",
                query=query,
                retrieved_at=_now().isoformat(),
                error="Provider request timed out",
                retryable=True,
            )

        def health(self):
            return {}

    set_provider_override(FailingProvider())
    response = test_client.post(
        "/api/tools/threat-intel", params={"ip": "203.0.113.9"}
    )
    assert response.status_code == 504
    detail = response.json()["detail"]
    assert detail["status"] == "TIMEOUT"
    assert detail["provider"] == "abuseipdb"
