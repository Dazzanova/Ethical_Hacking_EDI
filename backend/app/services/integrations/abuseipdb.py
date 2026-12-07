"""AbuseIPDB provider client.

Only the external API concerns live here: HTTP, retries, rate limiting,
circuit breaking, and normalization. Evidence mapping and investigation policy
live in ``threat_intel_service``.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Deque, Dict, Optional

import httpx

from app.services.integrations.base import ProviderObservation, ThreatIntelStatus
from app.services.integrations.config import ThreatIntelConfig


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class _SlidingWindowRateLimiter:
    """Bound outbound requests per rolling minute without blocking a worker."""

    def __init__(self, max_per_minute: int, clock: Callable[[], float] = time.monotonic):
        self.limit = max(1, int(max_per_minute))
        self._clock = clock
        self._timestamps: Deque[float] = deque()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        now = self._clock()
        with self._lock:
            while self._timestamps and self._timestamps[0] <= now - 60.0:
                self._timestamps.popleft()
            if len(self._timestamps) >= self.limit:
                return False
            self._timestamps.append(now)
            return True

    def remaining(self) -> int:
        now = self._clock()
        with self._lock:
            while self._timestamps and self._timestamps[0] <= now - 60.0:
                self._timestamps.popleft()
            return max(0, self.limit - len(self._timestamps))


class _CircuitBreaker:
    """Open after repeated transport/provider failures, then probe once."""

    def __init__(
        self,
        failure_threshold: int,
        cooldown_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.threshold = max(1, int(failure_threshold))
        self.cooldown = max(1.0, float(cooldown_seconds))
        self._clock = clock
        self._lock = threading.Lock()
        self.state = "closed"
        self.consecutive_failures = 0
        self.opened_at: Optional[float] = None

    def allow(self) -> bool:
        with self._lock:
            if self.state == "closed":
                return True
            if self.state == "half_open":
                return False
            if self.opened_at is not None and self._clock() - self.opened_at >= self.cooldown:
                self.state = "half_open"
                return True
            return False

    def record_success(self) -> None:
        with self._lock:
            self.state = "closed"
            self.consecutive_failures = 0
            self.opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self.consecutive_failures += 1
            if self.state == "half_open" or self.consecutive_failures >= self.threshold:
                self.state = "open"
                self.opened_at = self._clock()

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "state": self.state,
                "consecutive_failures": self.consecutive_failures,
                "opened_at": self.opened_at,
            }


class AbuseIPDBProvider:
    """Minimal, bounded AbuseIPDB v2 client.

    The provider never raises for an expected failure. Callers receive a
    normalized status so an unavailable or unauthenticated provider can be
    represented explicitly instead of being mistaken for benign intelligence.
    """

    name = "abuseipdb"

    def __init__(
        self,
        config: ThreatIntelConfig,
        *,
        transport: Optional[httpx.BaseTransport] = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.config = config
        self._transport = transport
        self._sleep = sleep
        self._rate_limiter = _SlidingWindowRateLimiter(
            config.max_requests_per_minute, clock=clock
        )
        self._circuit = _CircuitBreaker(
            config.circuit_failure_threshold,
            config.circuit_cooldown_seconds,
            clock=clock,
        )

    # ── State for operations ──────────────────────────────────────────────────
    def health(self) -> Dict[str, Any]:
        return {
            "provider": self.name,
            "configured": self.config.configured,
            "circuit": self._circuit.snapshot(),
            "rate_limit_remaining": self._rate_limiter.remaining(),
            "rate_limit_per_minute": self.config.max_requests_per_minute,
        }

    def _client(self, headers: Dict[str, str]) -> httpx.Client:
        return httpx.Client(
            timeout=self.config.timeout_seconds,
            transport=self._transport,
            headers=headers,
        )

    def lookup(self, query: str) -> ProviderObservation:
        retrieved_at = _utc_now_iso()
        if not self.config.api_key:
            return ProviderObservation(
                status=ThreatIntelStatus.NOT_CONFIGURED,
                provider=self.name,
                query=query,
                retrieved_at=retrieved_at,
                error="Provider credentials are not configured",
            )
        if not self._circuit.allow():
            return ProviderObservation(
                status=ThreatIntelStatus.CIRCUIT_OPEN,
                provider=self.name,
                query=query,
                retrieved_at=retrieved_at,
                error="Provider circuit breaker is open",
            )
        if not self._rate_limiter.allow():
            return ProviderObservation(
                status=ThreatIntelStatus.RATE_LIMITED,
                provider=self.name,
                query=query,
                retrieved_at=retrieved_at,
                error="Local provider rate limit exceeded",
            )

        last: Optional[ProviderObservation] = None
        for attempt in range(self.config.max_retries + 1):
            last = self._attempt(query, retrieved_at)
            if not last.retryable or attempt >= self.config.max_retries:
                break
            delay = min(2.0, 0.25 * (2**attempt))
            if last.status is ThreatIntelStatus.RATE_LIMITED:
                delay = min(5.0, max(delay, 1.0))
            self._sleep(delay)

        assert last is not None
        if last.status.succeeded:
            self._circuit.record_success()
        elif last.status in (
            ThreatIntelStatus.UNAVAILABLE,
            ThreatIntelStatus.TIMEOUT,
            ThreatIntelStatus.MALFORMED,
        ):
            self._circuit.record_failure()
        return last

    def _attempt(self, query: str, retrieved_at: str) -> ProviderObservation:
        headers = {
            "Accept": "application/json",
            "Key": self.config.api_key,
            "User-Agent": "CAIRA/1.0 threat-intel",
        }
        url = f"{self.config.base_url.rstrip('/')}/check"
        params = {"ipAddress": query, "maxAgeInDays": self.config.max_age_days}

        try:
            with self._client(headers) as client:
                response = client.get(url, params=params)
        except httpx.TimeoutException:
            return ProviderObservation(
                status=ThreatIntelStatus.TIMEOUT,
                provider=self.name,
                query=query,
                retrieved_at=retrieved_at,
                error="Provider request timed out",
                retryable=True,
            )
        except httpx.RequestError:
            return ProviderObservation(
                status=ThreatIntelStatus.UNAVAILABLE,
                provider=self.name,
                query=query,
                retrieved_at=retrieved_at,
                error="Provider network request failed",
                retryable=True,
            )

        code = response.status_code
        if code in (401, 403):
            return ProviderObservation(
                status=ThreatIntelStatus.AUTH_FAILED,
                provider=self.name,
                query=query,
                retrieved_at=retrieved_at,
                http_status=code,
                error="Provider authentication failed",
            )
        if code == 429:
            return ProviderObservation(
                status=ThreatIntelStatus.RATE_LIMITED,
                provider=self.name,
                query=query,
                retrieved_at=retrieved_at,
                http_status=code,
                error="Provider rate limit exceeded",
                retryable=True,
            )
        if code >= 500:
            return ProviderObservation(
                status=ThreatIntelStatus.UNAVAILABLE,
                provider=self.name,
                query=query,
                retrieved_at=retrieved_at,
                http_status=code,
                error="Provider is unavailable",
                retryable=True,
            )
        if code != 200:
            return ProviderObservation(
                status=ThreatIntelStatus.MALFORMED,
                provider=self.name,
                query=query,
                retrieved_at=retrieved_at,
                http_status=code,
                error="Provider rejected the request",
            )

        try:
            payload = response.json()
            data = payload.get("data") if isinstance(payload, dict) else None
            if not isinstance(data, dict):
                raise ValueError("missing data object")
            score = int(data.get("abuseConfidenceScore", 0))
            total = int(data.get("totalReports", 0))
            observation_time = data.get("lastReportedAt")
            if observation_time is not None and not isinstance(observation_time, str):
                raise ValueError("invalid lastReportedAt")
            whitelisted = data.get("isWhitelisted")
            if whitelisted is not None and not isinstance(whitelisted, bool):
                raise ValueError("invalid isWhitelisted")
        except (ValueError, TypeError, KeyError):
            return ProviderObservation(
                status=ThreatIntelStatus.MALFORMED,
                provider=self.name,
                query=query,
                retrieved_at=retrieved_at,
                http_status=code,
                error="Provider response was malformed",
            )

        status = (
            ThreatIntelStatus.NO_MATCH
            if total <= 0
            else ThreatIntelStatus.FOUND
        )
        return ProviderObservation(
            status=status,
            provider=self.name,
            query=query,
            retrieved_at=retrieved_at,
            source_record_id=str(data.get("ipAddress") or query),
            observation_time=observation_time,
            abuse_confidence_score=max(0, min(100, score)),
            total_reports=max(0, total),
            is_whitelisted=whitelisted,
            country_code=data.get("countryCode"),
            usage_type=data.get("usageType"),
            http_status=code,
            provider_payload={
                "abuseConfidenceScore": max(0, min(100, score)),
                "totalReports": max(0, total),
                "lastReportedAt": observation_time,
                "isWhitelisted": whitelisted,
                "countryCode": data.get("countryCode"),
                "usageType": data.get("usageType"),
            },
        )
