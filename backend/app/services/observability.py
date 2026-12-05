"""
Structured logging and in-process telemetry.

Logs are JSON when ``CAIRA_LOG_FORMAT=json`` (the default outside development);
per-investigation counters and latencies are kept in memory and exposed through
``/api/telemetry`` for dashboards and readiness checks.
"""

import json
import logging
import os
import threading
import time
from collections import Counter, deque
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Deque, Dict, Iterator, List, Optional


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key in ("alert_id", "investigation_id", "event", "duration_ms", "actor"):
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging() -> None:
    """Configure root logging once, idempotently."""
    root = logging.getLogger()
    if getattr(root, "_caira_configured", False):
        return
    fmt = os.getenv("CAIRA_LOG_FORMAT", "json").lower()
    handler = logging.StreamHandler()
    if fmt == "text":
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
        )
    else:
        handler.setFormatter(JsonFormatter())
    root.handlers = [handler]
    root.setLevel(os.getenv("CAIRA_LOG_LEVEL", "INFO").upper())
    root._caira_configured = True  # type: ignore[attr-defined]


class TelemetryRegistry:
    """Bounded, thread-safe counters and latency samples."""

    def __init__(self, max_samples: int = 500):
        self._lock = threading.Lock()
        self._counters: Counter = Counter()
        self._durations: Deque[float] = deque(maxlen=max_samples)
        self._recent: Deque[Dict[str, Any]] = deque(maxlen=100)
        self.started_at = time.time()

    def increment(self, name: str, amount: int = 1) -> None:
        with self._lock:
            self._counters[name] += amount

    def record_investigation(
        self,
        alert_id: str,
        duration_ms: float,
        *,
        confidence: Optional[float] = None,
        classification: Optional[str] = None,
        outcome: str = "success",
    ) -> None:
        with self._lock:
            self._counters[f"investigations.{outcome}"] += 1
            self._durations.append(float(duration_ms))
            self._recent.append(
                {
                    "alert_id": alert_id,
                    "duration_ms": round(duration_ms, 3),
                    "confidence": confidence,
                    "classification": classification,
                    "outcome": outcome,
                    "ts": datetime.now(timezone.utc).isoformat(),
                }
            )

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            durations: List[float] = list(self._durations)
            recent = list(self._recent)
            counters = dict(self._counters)
        durations.sort()

        def percentile(p: float) -> Optional[float]:
            if not durations:
                return None
            index = min(len(durations) - 1, int(round((len(durations) - 1) * p)))
            return round(durations[index], 3)

        return {
            "uptime_seconds": round(time.time() - self.started_at, 1),
            "counters": counters,
            "latency_ms": {
                "count": len(durations),
                "p50": percentile(0.50),
                "p95": percentile(0.95),
                "max": round(durations[-1], 3) if durations else None,
            },
            "recent_investigations": recent,
        }


metrics = TelemetryRegistry()


@contextmanager
def investigation_span(alert_id: str) -> Iterator[Dict[str, Any]]:
    """Time an investigation and record its outcome, even on failure."""
    started = time.perf_counter()
    record: Dict[str, Any] = {"alert_id": alert_id, "outcome": "success"}
    try:
        yield record
    except Exception:
        record["outcome"] = "error"
        raise
    finally:
        duration_ms = (time.perf_counter() - started) * 1000
        metrics.record_investigation(
            alert_id,
            duration_ms,
            confidence=record.get("confidence"),
            classification=record.get("classification"),
            outcome=record["outcome"],
        )
