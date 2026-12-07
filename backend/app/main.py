import logging
import os
import secrets
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.database import engine, Base, SessionLocal, resolve_database_url
from app.api.router import api_router
from app.api.operator_sessions import router as operator_sessions_router
from app.services.seeder import seed_database
from app.services.audit_immutability import protect_audit_immutability
from app.services.health import liveness, production_checks, readiness_status
from app.services.identity import Actor, resolve_role_for_key, role_binding_enabled, verify_operator_assertion
from app.services.observability import configure_logging
from app.services.operator_sessions import consume_assertion_jti

logger = logging.getLogger(__name__)


API_KEY_ENV = "CAIRA_API_KEY"


def _auto_create_schema() -> bool:
    """
    SQLite dev uses create_all for zero-config startup. Production and
    PostgreSQL require Alembic migrations instead.
    """
    explicit = os.getenv("CAIRA_AUTO_CREATE_SCHEMA")
    if explicit is not None:
        return explicit.strip().lower() in ("1", "true", "yes", "on")
    if os.getenv("CAIRA_ENV", "development").lower() == "production":
        return False
    return resolve_database_url().startswith("sqlite")


def _resolved_cors_origins() -> list[str]:
    raw = os.getenv(
        "CAIRA_ALLOWED_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000",
    )
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


def _safety_guard() -> str:
    """Report the live containment posture instead of a static claim."""
    real_actions = os.getenv("CAIRA_ALLOW_REAL_ACTIONS", "false").lower() == "true"
    adapter = (os.getenv("CAIRA_ACTION_ADAPTER", "dry_run") or "dry_run").strip().lower()
    if real_actions and adapter != "dry_run":
        return (
            f"REAL ACTIONS ENABLED — adapter={adapter}; execution remains "
            "confidence-, approval-, and role-gated"
        )
    return "SIMULATION-FIRST — real actions disabled (dry-run adapter)"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Create schema for local development, or require migrations in production."""
    configure_logging()
    config_checks = production_checks()
    for warning in config_checks["warnings"]:
        logger.warning(warning, extra={"event": "startup_config_warning"})
    if config_checks.get("errors"):
        raise RuntimeError("Unsafe production configuration: " + "; ".join(config_checks["errors"]))

    if _auto_create_schema():
        Base.metadata.create_all(bind=engine)
        logger.info("schema auto-created (development mode)", extra={"event": "schema_ready"})
    else:
        logger.info(
            "schema auto-create disabled; run `alembic upgrade head`",
            extra={"event": "schema_ready"},
        )

    from sqlalchemy import inspect

    if "audit_trails" in inspect(engine).get_table_names():
        protect_audit_immutability()

    # Re-install the last applied confidence policy so recalibration survives
    # a process restart. Missing table (pre-migration) is tolerated.
    if "confidence_policy_versions" in inspect(engine).get_table_names():
        from app.services.policy_store import load_active_policy

        policy_session = SessionLocal()
        try:
            active = load_active_policy(policy_session)
            logger.info(
                "active confidence policy loaded"
                if active
                else "no persisted confidence policy; using defaults",
                extra={"event": "policy_loaded"},
            )
        finally:
            policy_session.close()

    seed_enabled = os.getenv("CAIRA_SEED_DEMO_DATA", "true").lower() not in (
        "false",
        "0",
        "no",
    )
    if seed_enabled:
        db_session = SessionLocal()
        try:
            seed_database(db_session)
        finally:
            db_session.close()

    yield


app = FastAPI(
    title="CAIRA — Confidence-aware Adaptive Incident Response Agent API",
    description="Evidence-gated AI cybersecurity incident response and evaluation platform.",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# CORS is restricted to explicitly allowed origins. Credentials are disabled
# when a wildcard origin is configured (browsers reject that combination).
cors_origins = _resolved_cors_origins()
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials="*" not in cors_origins,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def enforce_api_key(request: Request, call_next):
    """Authenticate API traffic through OIDC-BFF assertions or service keys.

    Health/readiness and framework docs remain public. Request-supplied actor
    and role headers never grant privilege.
    """
    if not request.url.path.startswith("/api/"):
        return await call_next(request)

    provided = request.headers.get("X-API-Key", "")
    production = os.getenv("CAIRA_ENV", "development").lower() == "production"
    assertion = request.headers.get("X-Operator-Assertion", "")
    if assertion:
        try:
            actor = verify_operator_assertion(assertion)
        except ValueError:
            return JSONResponse(status_code=401, content={"detail": "Invalid operator assertion"})
        if production and not actor.session_id_hash:
            return JSONResponse(status_code=401, content={"detail": "Operator assertion has no live session binding"})
        try:
            if not consume_assertion_jti(
                actor.assertion_jti or "", int(time.time()) + 90,
                session_id_hash=actor.session_id_hash,
                operator_id=actor.operator_id,
                role=actor.role,
            ):
                return JSONResponse(status_code=401, content={"detail": "Operator assertion was already used"})
        except Exception:
            logger.exception("operator assertion replay protection unavailable")
            return JSONResponse(status_code=503, content={"detail": "Operator assertion verification unavailable"})
        request.state.actor = actor
        return await call_next(request)

    if production and not role_binding_enabled() and len(os.getenv("CAIRA_OPERATOR_ASSERTION_SECRET", "").encode()) < 32:
        return JSONResponse(
            status_code=503,
            content={"detail": "Production API requires role keys or operator assertion configuration"},
        )

    if production and not role_binding_enabled() and not os.getenv(API_KEY_ENV):
        return JSONResponse(status_code=401, content={"detail": "Trusted operator assertion required"})

    if role_binding_enabled():
        role = resolve_role_for_key(provided)
        if role is None:
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid or missing API key"},
            )
        request.state.actor = Actor(
            name=f"{role}@service-key", operator_id=f"service:{role}", role=role,
            identity_type="service",
        )
        request.state.role = role
    else:
        configured_key = os.getenv(API_KEY_ENV)
        if configured_key and not secrets.compare_digest(provided, configured_key):
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid or missing API key"},
            )
        # Local no-secret mode is intentionally analyst-only. A shared key is
        # still a service identity; X-Actor/X-Role can never grant privilege.
        role = "analyst"
        request.state.role = role
        is_service_key = bool(configured_key)
        request.state.actor = Actor(
            name="analyst@service-key" if is_service_key else "local-analyst",
            operator_id="service:analyst" if is_service_key else "local:analyst",
            role=role,
            identity_type="service" if is_service_key else "local",
        )
    return await call_next(request)


app.include_router(api_router)
app.include_router(operator_sessions_router)


@app.get("/")
def root():
    return {
        "status": "ONLINE",
        "system": "CAIRA — Confidence-aware Adaptive Incident Response Agent",
        "version": "1.0.0",
        "docs": "/docs",
        "safety_guard": _safety_guard(),
    }


@app.get("/health")
def health():
    return liveness()


@app.get("/ready")
def ready():
    checks = readiness_status(engine)
    status_code = 200 if checks["ready"] else 503
    return JSONResponse(status_code=status_code, content=checks)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
