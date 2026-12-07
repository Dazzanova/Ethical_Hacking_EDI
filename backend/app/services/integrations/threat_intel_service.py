"""Evidence mapping and investigation-facing behaviour for threat intelligence.

The rest of the application calls :func:`lookup_threat_intel`. It selects the
configured provider, applies freshness/reliability policy, and returns either a
persisted-evidence candidate or an explicit failure result. A failed or empty
lookup is never converted into benign evidence.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.schemas.schemas import EvidenceItem
from app.services.evaluation_context import EvaluationContext
from app.services.integrations.abuseipdb import AbuseIPDBProvider
from app.services.integrations.base import ProviderObservation, ThreatIntelStatus
from app.services.integrations.config import (
    ThreatIntelConfig,
    get_config,
    reset_config_cache,
)
from app.services.integrations.health import threat_intel_health
from app.services.observability import metrics
from app.services.tools import threat_intel_lookup as local_threat_intel_lookup


@dataclass
class ThreatIntelResult:
    status: ThreatIntelStatus
    provider: str
    query: str
    retrieved_at: str
    source_record_id: Optional[str] = None
    observation_time: Optional[str] = None
    stale: bool = False
    freshness_days: Optional[float] = None
    evidence: Optional[EvidenceItem] = None
    error: Optional[str] = None
    http_status: Optional[int] = None
    retryable: bool = False
    fallback_used: bool = False
    provider_payload: Dict[str, Any] = field(default_factory=dict)

    def to_tool_result(self) -> Dict[str, Any]:
        """Return the payload the agent tool sees."""
        if self.evidence is not None:
            payload = self.evidence.model_dump()
            payload.update(
                {
                    "status": self.status.value,
                    "provider": self.provider,
                    "source_record_id": self.source_record_id,
                    "query": self.query,
                    "retrieved_at": self.retrieved_at,
                    "observation_time": self.observation_time,
                    "stale": self.stale,
                    "freshness_days": self.freshness_days,
                    "fallback_used": self.fallback_used,
                }
            )
            return payload
        return {
            "error": self.error or self.status.value,
            "status": self.status.value,
            "provider": self.provider,
            "query": self.query,
            "retrieved_at": self.retrieved_at,
            "retryable": self.retryable,
            # Signals to the agent loop that the tool ran but the external
            # source was unavailable, so it must not retry forever.
            "tool_completed": True,
        }


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_timestamp(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _freshness(
    retrieved_at: str, observation_time: Optional[str], stale_days: int
) -> tuple[float, Optional[float], bool]:
    observed = _parse_timestamp(observation_time)
    retrieved = _parse_timestamp(retrieved_at)
    if observed is None or retrieved is None:
        return 1.0, None, False
    age_days = max(0.0, (retrieved - observed).total_seconds() / 86400.0)
    if age_days <= 7:
        factor = 1.0
    elif age_days >= stale_days:
        factor = 0.35
    else:
        span = max(1.0, float(stale_days - 7))
        factor = 1.0 - 0.65 * ((age_days - 7.0) / span)
    return round(max(0.35, min(1.0, factor)), 3), round(age_days, 2), age_days > stale_days


def _base_content(
    observation: ProviderObservation,
    status: ThreatIntelStatus,
    stale: bool,
    freshness_days: Optional[float],
) -> Dict[str, Any]:
    return {
        "status": status.value,
        "provider": observation.provider,
        "source_record_id": observation.source_record_id or observation.query,
        "query": observation.query,
        "retrieved_at": observation.retrieved_at,
        "observation_time": observation.observation_time,
        "stale": stale,
        "freshness_days": freshness_days,
        "abuse_confidence_score": observation.abuse_confidence_score,
        "total_reports": observation.total_reports,
        "last_reported_at": observation.observation_time,
        "country_code": observation.country_code,
        "is_whitelisted": observation.is_whitelisted,
        "usage_type": observation.usage_type,
    }


def observation_to_result(
    observation: ProviderObservation, config: ThreatIntelConfig
) -> ThreatIntelResult:
    """Map a provider observation to evidence without bypassing trust policy."""
    if not observation.status.succeeded:
        return ThreatIntelResult(
            status=observation.status,
            provider=observation.provider,
            query=observation.query,
            retrieved_at=observation.retrieved_at,
            source_record_id=observation.source_record_id,
            observation_time=observation.observation_time,
            error=observation.error or "Provider lookup failed",
            http_status=observation.http_status,
            retryable=observation.retryable,
        )

    freshness, age_days, stale = _freshness(
        observation.retrieved_at, observation.observation_time, config.stale_days
    )
    source_id = f"{observation.provider}:{observation.source_record_id or observation.query}"
    common = dict(
        source_tool="threat_intel_lookup",
        source_id=source_id,
        independence_group="external_threat_intel",
        observed_at=observation.observation_time or observation.retrieved_at,
    )

    if observation.status is ThreatIntelStatus.NO_MATCH:
        content = _base_content(observation, ThreatIntelStatus.NO_MATCH, False, None)
        content["note"] = "provider returned no matching reports"
        evidence = EvidenceItem(
            trust_tier="untrusted",
            raw_strength=0.0,
            reliability=0.0,
            signal="unknown",
            content=content,
            **common,
        )
        return ThreatIntelResult(
            status=ThreatIntelStatus.NO_MATCH,
            provider=observation.provider,
            query=observation.query,
            retrieved_at=observation.retrieved_at,
            source_record_id=observation.source_record_id or observation.query,
            observation_time=observation.observation_time,
            evidence=evidence,
        )

    score = (observation.abuse_confidence_score or 0) / 100.0
    if observation.is_whitelisted:
        signal, strength = "benign", round(0.5 * freshness, 4)
        reliability = round(0.75 * (0.5 + 0.5 * freshness), 4)
    elif score >= 0.5:
        signal, strength = "malicious", round(min(1.0, score * freshness), 4)
        reliability = round(0.85 * (0.5 + 0.5 * freshness), 4)
    elif score <= 0.20:
        signal, strength = "benign", round(0.4 * freshness, 4)
        reliability = round(0.70 * (0.5 + 0.5 * freshness), 4)
    else:
        # A mid-band score is genuinely inconclusive; never call it benign and
        # never let it add malicious strength.
        signal, strength = "unknown", 0.0
        reliability = 0.2

    final_status = ThreatIntelStatus.STALE if stale else ThreatIntelStatus.FOUND
    content = _base_content(observation, final_status, stale, age_days)
    content["note"] = (
        "stale provider observation; reliability and strength reduced"
        if stale
        else "external threat-intelligence observation"
    )
    evidence = EvidenceItem(
        trust_tier="corroborated",
        raw_strength=strength,
        reliability=reliability,
        signal=signal,
        content=content,
        **common,
    )
    return ThreatIntelResult(
        status=final_status,
        provider=observation.provider,
        query=observation.query,
        retrieved_at=observation.retrieved_at,
        source_record_id=observation.source_record_id or observation.query,
        observation_time=observation.observation_time,
        stale=stale,
        freshness_days=age_days,
        evidence=evidence,
        provider_payload=observation.provider_payload,
    )


def _local_result(
    db: Session, ip: str, status: ThreatIntelStatus = ThreatIntelStatus.LOCAL
) -> ThreatIntelResult:
    evidence = local_threat_intel_lookup(db, ip)
    return ThreatIntelResult(
        status=status,
        provider="local_sqlite",
        query=ip,
        retrieved_at=_utc_now_iso(),
        source_record_id=evidence.source_id or ip,
        observation_time=evidence.observed_at,
        evidence=evidence,
    )


# ── Provider construction ─────────────────────────────────────────────────────
_lock = threading.Lock()
_provider_cache: Dict[tuple, AbuseIPDBProvider] = {}
_provider_override = None


def _config_key(config: ThreatIntelConfig) -> tuple:
    return (
        config.provider,
        config.api_key,
        config.base_url,
        config.timeout_seconds,
        config.max_retries,
        config.max_requests_per_minute,
        config.stale_days,
        config.max_age_days,
        config.circuit_failure_threshold,
        config.circuit_cooldown_seconds,
    )


def _provider_for(config: ThreatIntelConfig) -> AbuseIPDBProvider:
    global _provider_override
    if _provider_override is not None:
        return _provider_override
    key = _config_key(config)
    with _lock:
        provider = _provider_cache.get(key)
        if provider is None:
            provider = AbuseIPDBProvider(config)
            _provider_cache[key] = provider
        return provider


def set_provider_override(provider) -> None:
    """Inject a provider in tests."""
    global _provider_override
    _provider_override = provider


def reset_provider_state() -> None:
    """Reset cached configuration, providers, and health counters (tests)."""
    global _provider_override
    with _lock:
        _provider_cache.clear()
    _provider_override = None
    reset_config_cache()
    threat_intel_health.reset()


def _record(result: ThreatIntelResult, started: float) -> None:
    latency_ms = (time.perf_counter() - started) * 1000.0
    threat_intel_health.record(
        result.provider,
        result.status.value,
        latency_ms=latency_ms,
        error=result.error,
    )
    metrics.increment("threat_intel.requests")
    metrics.increment(f"threat_intel.status.{result.status.value.lower()}")


def lookup_threat_intel(db: Session, ip: str) -> ThreatIntelResult:
    """Resolve an indicator through the configured provider.

    ``local`` (the default) and evaluations preserve deterministic SQLite
    behaviour. External provider failures are returned as explicit statuses;
    they never become benign evidence. Local fallback only occurs when the
    operator explicitly sets ``CAIRA_THREAT_INTEL_FALLBACK_TO_LOCAL=true``.
    """
    started = time.perf_counter()
    try:
        config = get_config()
    except ValueError as exc:
        result = ThreatIntelResult(
            status=ThreatIntelStatus.NOT_CONFIGURED,
            provider="invalid",
            query=ip,
            retrieved_at=_utc_now_iso(),
            error=str(exc),
        )
        _record(result, started)
        return result

    # Deterministic evaluation must never depend on an external service.
    if config.provider == "local" or EvaluationContext.is_in_evaluation():
        result = _local_result(db, ip)
        _record(result, started)
        return result

    if not config.configured:
        result = ThreatIntelResult(
            status=ThreatIntelStatus.NOT_CONFIGURED,
            provider=config.provider,
            query=ip,
            retrieved_at=_utc_now_iso(),
            error="External threat-intel provider is selected but no API key is configured",
        )
        _record(result, started)
        return result

    try:
        observation = _provider_for(config).lookup(ip)
    except Exception as exc:  # defensive: a provider bug must not kill a job
        observation = ProviderObservation(
            status=ThreatIntelStatus.UNAVAILABLE,
            provider=config.provider,
            query=ip,
            retrieved_at=_utc_now_iso(),
            error=f"Provider client error: {type(exc).__name__}",
            retryable=True,
        )

    if observation.status.succeeded:
        result = observation_to_result(observation, config)
        _record(result, started)
        return result

    if config.fallback_to_local:
        result = _local_result(
            db, ip, status=ThreatIntelStatus.LOCAL_FALLBACK
        )
        result.fallback_used = True
        if result.evidence is not None:
            content = dict(result.evidence.content)
            content.update(
                {
                    "fallback_used": True,
                    "external_status": observation.status.value,
                    "external_provider": observation.provider,
                    "external_error": observation.error,
                }
            )
            result.evidence = result.evidence.model_copy(update={"content": content})
        _record(result, started)
        return result

    result = ThreatIntelResult(
        status=observation.status,
        provider=observation.provider,
        query=ip,
        retrieved_at=observation.retrieved_at,
        source_record_id=observation.source_record_id,
        observation_time=observation.observation_time,
        error=observation.error,
        http_status=observation.http_status,
        retryable=observation.retryable,
    )
    _record(result, started)
    return result


def threat_intel_health_snapshot() -> Dict[str, Any]:
    """Safe operational status; never includes credentials."""
    try:
        config = get_config()
    except ValueError as exc:
        return {
            "configured": False,
            "configuration_error": str(exc),
            "provider": None,
            "health": threat_intel_health.snapshot(),
        }
    snapshot = {
        "provider": config.provider,
        "configured": config.configured,
        "config": config.sanitized(),
        "health": threat_intel_health.snapshot(),
    }
    if config.provider != "local":
        try:
            snapshot["provider_health"] = _provider_for(config).health()
        except Exception as exc:
            snapshot["provider_health"] = {
                "error": f"provider health unavailable: {type(exc).__name__}"
            }
    return snapshot
