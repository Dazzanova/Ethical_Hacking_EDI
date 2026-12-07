"""Provider-neutral contracts for external threat-intelligence integrations.

External API clients live in provider modules (for example ``abuseipdb.py``).
This module intentionally contains no HTTP, credentials, or evidence-mapping
logic so additional providers can be added without changing the investigation
pipeline.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional, Protocol


class ThreatIntelStatus(str, Enum):
    """Outcome of one provider lookup.

    ``FOUND`` and ``NO_MATCH`` are successful lookups. Every other status is a
    failure or degradation and must never be treated as benign evidence.
    """

    FOUND = "FOUND"
    NO_MATCH = "NO_MATCH"
    STALE = "STALE"
    UNAVAILABLE = "UNAVAILABLE"
    AUTH_FAILED = "AUTH_FAILED"
    RATE_LIMITED = "RATE_LIMITED"
    TIMEOUT = "TIMEOUT"
    MALFORMED = "MALFORMED"
    NOT_CONFIGURED = "NOT_CONFIGURED"
    CIRCUIT_OPEN = "CIRCUIT_OPEN"
    LOCAL = "LOCAL"
    LOCAL_FALLBACK = "LOCAL_FALLBACK"

    @property
    def succeeded(self) -> bool:
        return self in (
            ThreatIntelStatus.FOUND,
            ThreatIntelStatus.NO_MATCH,
            ThreatIntelStatus.STALE,
            ThreatIntelStatus.LOCAL,
            ThreatIntelStatus.LOCAL_FALLBACK,
        )


@dataclass
class ProviderObservation:
    """Normalized result returned by a concrete provider client."""

    status: ThreatIntelStatus
    provider: str
    query: str
    retrieved_at: str
    source_record_id: Optional[str] = None
    observation_time: Optional[str] = None
    abuse_confidence_score: Optional[int] = None
    total_reports: Optional[int] = None
    is_whitelisted: Optional[bool] = None
    country_code: Optional[str] = None
    usage_type: Optional[str] = None
    http_status: Optional[int] = None
    error: Optional[str] = None
    retryable: bool = False
    provider_payload: Dict[str, Any] = field(default_factory=dict)


class ThreatIntelProvider(Protocol):
    """Interface every threat-intelligence provider must implement."""

    name: str

    def lookup(self, query: str) -> ProviderObservation:
        """Return a normalized observation for an indicator."""

    def health(self) -> Dict[str, Any]:
        """Return provider state suitable for an operations endpoint."""
