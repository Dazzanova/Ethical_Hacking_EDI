"""Signed generic webhook adapter for SOAR platforms and custom endpoints."""

import hashlib
import hmac
import json
import os
import time
from typing import Optional
from urllib.parse import urlparse

import requests

from app.services.containment.base import ActionContext, AdapterResult

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
_MAX_RESPONSE_BYTES = 512


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


class WebhookAdapter:
    name = "webhook"

    def __init__(
        self,
        url: str,
        secret: str,
        timeout_seconds: float = 5.0,
        retries: int = 2,
    ):
        self.url = self._validate_url(url)
        if not secret:
            raise ValueError("CAIRA_WEBHOOK_SECRET is required for the webhook adapter")
        self.secret = secret
        self.timeout_seconds = timeout_seconds
        self.retries = max(0, retries)

    @classmethod
    def from_env(cls) -> "WebhookAdapter":
        return cls(
            url=os.getenv("CAIRA_WEBHOOK_URL", ""),
            secret=os.getenv("CAIRA_WEBHOOK_SECRET", ""),
            timeout_seconds=_env_float("CAIRA_WEBHOOK_TIMEOUT", 5.0),
            retries=_env_int("CAIRA_WEBHOOK_RETRIES", 2),
        )

    @staticmethod
    def _validate_url(url: str) -> str:
        parsed = urlparse(url)
        if not parsed.hostname:
            raise ValueError("CAIRA_WEBHOOK_URL must be an absolute URL")
        if parsed.username or parsed.password:
            raise ValueError("CAIRA_WEBHOOK_URL must not embed credentials")
        if parsed.scheme == "https":
            return url
        if parsed.scheme == "http" and parsed.hostname in _LOCAL_HOSTS:
            return url
        raise ValueError("CAIRA_WEBHOOK_URL must use HTTPS outside localhost")

    def _sign(self, body: bytes) -> str:
        digest = hmac.new(self.secret.encode("utf-8"), body, hashlib.sha256)
        return f"sha256={digest.hexdigest()}"

    def execute(self, context: ActionContext) -> AdapterResult:
        body = json.dumps(
            context.as_payload(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "X-CAIRA-Signature": self._sign(body),
            "X-CAIRA-Idempotency-Key": context.idempotency_key,
        }

        last_error: Optional[str] = None
        for attempt in range(self.retries + 1):
            try:
                response = requests.post(
                    self.url,
                    data=body,
                    headers=headers,
                    timeout=self.timeout_seconds,
                    allow_redirects=False,
                    stream=True,
                )
                snippet = response.raw.read(_MAX_RESPONSE_BYTES, decode_content=True)
                detail = snippet.decode("utf-8", errors="replace")[:300]
                if 200 <= response.status_code < 300:
                    return AdapterResult(
                        ok=True,
                        reference=response.headers.get("X-CAIRA-Reference")
                        or f"HTTP-{response.status_code}",
                        detail=detail or None,
                        status_code=response.status_code,
                    )
                last_error = f"HTTP {response.status_code}: {detail}"
                # Client errors are not retried; they will not succeed unchanged.
                if response.status_code < 500:
                    break
            except requests.RequestException as exc:
                last_error = f"{type(exc).__name__}: {exc}"
            if attempt < self.retries:
                time.sleep(0.2 * (attempt + 1))

        return AdapterResult(ok=False, detail=last_error, status_code=None)
