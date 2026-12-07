"""Threat-intelligence provider configuration and safety bounds."""

from __future__ import annotations

import os
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Optional


def _int(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        return max(minimum, min(int(os.getenv(name, str(default))), maximum))
    except (TypeError, ValueError):
        return default


def _float(name: str, default: float, minimum: float, maximum: float) -> float:
    try:
        return max(minimum, min(float(os.getenv(name, str(default))), maximum))
    except (TypeError, ValueError):
        return default


def _bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


VALID_PROVIDERS = {"local", "abuseipdb"}


@dataclass(frozen=True)
class ThreatIntelConfig:
    """Runtime configuration.

    The API key is excluded from ``repr`` so it cannot leak through logs or
    exception messages. ``provider='local'`` is the default and preserves the
    deterministic SQLite-backed behaviour used by development and evaluation.
    """

    provider: str = "local"
    api_key: str = field(default="", repr=False)
    base_url: str = "https://api.abuseipdb.com/api/v2"
    timeout_seconds: float = 5.0
    max_retries: int = 2
    max_requests_per_minute: int = 60
    stale_days: int = 90
    max_age_days: int = 90
    circuit_failure_threshold: int = 5
    circuit_cooldown_seconds: float = 60.0
    fallback_to_local: bool = False

    @property
    def configured(self) -> bool:
        if self.provider == "local":
            return True
        return bool(self.api_key)

    def sanitized(self) -> dict:
        """Serializable configuration with no secret material."""
        return {
            "provider": self.provider,
            "base_url": self.base_url,
            "timeout_seconds": self.timeout_seconds,
            "max_retries": self.max_retries,
            "max_requests_per_minute": self.max_requests_per_minute,
            "stale_days": self.stale_days,
            "max_age_days": self.max_age_days,
            "circuit_failure_threshold": self.circuit_failure_threshold,
            "circuit_cooldown_seconds": self.circuit_cooldown_seconds,
            "fallback_to_local": self.fallback_to_local,
            "configured": self.configured,
        }


def from_env() -> ThreatIntelConfig:
    provider = os.getenv("CAIRA_THREAT_INTEL_PROVIDER", "local").strip().lower()
    if provider not in VALID_PROVIDERS:
        raise ValueError(
            f"Unsupported CAIRA_THREAT_INTEL_PROVIDER={provider!r}; "
            f"expected one of {sorted(VALID_PROVIDERS)}"
        )
    return ThreatIntelConfig(
        provider=provider,
        api_key=(
            os.getenv("CAIRA_ABUSEIPDB_API_KEY", "")
            or os.getenv("CAIRA_THREAT_INTEL_API_KEY", "")
        ).strip(),
        base_url=os.getenv(
            "CAIRA_THREAT_INTEL_BASE_URL", "https://api.abuseipdb.com/api/v2"
        ).strip(),
        timeout_seconds=_float("CAIRA_THREAT_INTEL_TIMEOUT_SECONDS", 5.0, 0.2, 30.0),
        max_retries=_int("CAIRA_THREAT_INTEL_MAX_RETRIES", 2, 0, 5),
        max_requests_per_minute=_int(
            "CAIRA_THREAT_INTEL_MAX_REQUESTS_PER_MINUTE", 60, 1, 10000
        ),
        stale_days=_int("CAIRA_THREAT_INTEL_STALE_DAYS", 90, 1, 3650),
        max_age_days=_int("CAIRA_THREAT_INTEL_MAX_AGE_DAYS", 90, 1, 3650),
        circuit_failure_threshold=_int(
            "CAIRA_THREAT_INTEL_CIRCUIT_FAILURES", 5, 1, 100
        ),
        circuit_cooldown_seconds=_float(
            "CAIRA_THREAT_INTEL_CIRCUIT_COOLDOWN_SECONDS", 60.0, 1.0, 3600.0
        ),
        fallback_to_local=_bool("CAIRA_THREAT_INTEL_FALLBACK_TO_LOCAL", False),
    )


@lru_cache(maxsize=1)
def get_config() -> ThreatIntelConfig:
    return from_env()


def reset_config_cache() -> None:
    """Clear cached environment configuration (used by tests)."""
    get_config.cache_clear()


def with_overrides(config: ThreatIntelConfig, **changes) -> ThreatIntelConfig:
    """Return a copy for tests without mutating the cached configuration."""
    return replace(config, **changes)
