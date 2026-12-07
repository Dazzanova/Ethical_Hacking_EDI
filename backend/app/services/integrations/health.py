"""Thread-safe operational health counters for external integrations."""

from __future__ import annotations

import threading
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, Optional


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class IntegrationHealth:
    """In-process counters and last-outcome state.

    Counters are intentionally in-process and reset on restart (matching the
    existing telemetry registry). They are sufficient for the operations
    endpoint and structured logs; durable metrics belong in the deployment's
    metrics backend.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: Counter = Counter()
        self.last_success_at: Optional[str] = None
        self.last_failure_at: Optional[str] = None
        self.last_error: Optional[str] = None
        self.consecutive_failures = 0
        self.started_at = _now_iso()

    def record(
        self,
        provider: str,
        status: str,
        *,
        latency_ms: Optional[float] = None,
        error: Optional[str] = None,
    ) -> None:
        with self._lock:
            self._counters[f"threat_intel.requests"] += 1
            self._counters[f"threat_intel.status.{status.lower()}"] += 1
            self._counters[f"threat_intel.provider.{provider}"] += 1
            if latency_ms is not None:
                self._counters["threat_intel.latency_samples"] += 1
                self._counters["threat_intel.latency_ms_total"] += int(latency_ms)
            succeeded = status in {
                "FOUND",
                "NO_MATCH",
                "STALE",
                "LOCAL",
                "LOCAL_FALLBACK",
            }
            if succeeded:
                self.last_success_at = _now_iso()
                self.consecutive_failures = 0
            else:
                self.last_failure_at = _now_iso()
                self.last_error = (error or status)[:300]
                self.consecutive_failures += 1

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            counters = dict(self._counters)
        samples = counters.get("threat_intel.latency_samples", 0)
        total = counters.get("threat_intel.latency_ms_total", 0)
        return {
            "started_at": self.started_at,
            "counters": counters,
            "average_latency_ms": round(total / samples, 2) if samples else None,
            "last_success_at": self.last_success_at,
            "last_failure_at": self.last_failure_at,
            "last_error": self.last_error,
            "consecutive_failures": self.consecutive_failures,
        }

    def reset(self) -> None:
        """Reset counters (used by tests)."""
        with self._lock:
            self._counters.clear()
            self.last_success_at = None
            self.last_failure_at = None
            self.last_error = None
            self.consecutive_failures = 0
            self.started_at = _now_iso()


threat_intel_health = IntegrationHealth()
