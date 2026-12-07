"""Standalone CAIRA investigation worker: ``python -m app.worker``."""

import logging
import os

from app.database import Base, engine
from app.models import domain  # noqa: F401 - register ORM models
from app.services.audit_immutability import protect_audit_immutability
from app.services.investigation_jobs import run_worker
from app.services.observability import configure_logging


def main() -> None:
    configure_logging()
    if os.getenv("CAIRA_AUTO_CREATE_SCHEMA", "false").lower() in {"1", "true", "yes", "on"}:
        Base.metadata.create_all(bind=engine)
    protect_audit_immutability()
    run_worker(float(os.getenv("CAIRA_WORKER_POLL_SECONDS", "1")))


if __name__ == "__main__":
    main()
