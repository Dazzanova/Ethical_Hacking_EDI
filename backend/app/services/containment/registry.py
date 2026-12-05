"""Adapter selection."""

import os

from app.services.containment.base import ContainmentAdapter
from app.services.containment.dry_run import DryRunAdapter
from app.services.containment.webhook import WebhookAdapter

DEFAULT_ADAPTER = "dry_run"
ADAPTER_NAMES = ("dry_run", "webhook")


def configured_adapter_name() -> str:
    return (os.getenv("CAIRA_ACTION_ADAPTER", DEFAULT_ADAPTER) or DEFAULT_ADAPTER).strip().lower()


def get_adapter(name: str | None = None) -> ContainmentAdapter:
    selected = (name or configured_adapter_name()).strip().lower()
    if selected == "dry_run":
        return DryRunAdapter()
    if selected == "webhook":
        return WebhookAdapter.from_env()
    raise ValueError(
        f"Unknown containment adapter {selected!r}; expected one of {ADAPTER_NAMES}"
    )
