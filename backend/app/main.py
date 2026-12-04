import logging
import os
import secrets
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.database import engine, Base, SessionLocal
from app.api.router import api_router
from app.services.seeder import seed_database
from app.services.audit_immutability import protect_audit_immutability

logger = logging.getLogger(__name__)

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
API_KEY_ENV = "CAIRA_API_KEY"


def _resolved_cors_origins() -> list[str]:
    raw = os.getenv(
        "CAIRA_ALLOWED_ORIGINS",
        "http://localhost:3000,http://127.0.0.1:3000",
    )
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Create schema, enforce audit immutability, optionally seed demo data."""
    Base.metadata.create_all(bind=engine)
    protect_audit_immutability()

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
    """Require X-API-Key for mutating requests when CAIRA_API_KEY is configured."""
    configured_key = os.getenv(API_KEY_ENV)
    if configured_key and request.method not in SAFE_METHODS:
        provided = request.headers.get("X-API-Key", "")
        if not secrets.compare_digest(provided, configured_key):
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid or missing API key"},
            )
    return await call_next(request)


app.include_router(api_router)


@app.get("/")
def root():
    return {
        "status": "ONLINE",
        "system": "CAIRA — Confidence-aware Adaptive Incident Response Agent",
        "version": "1.0.0",
        "docs": "/docs",
        "safety_guard": "SIMULATION MODE ACTIVE — NO REAL INFRASTRUCTURE MODIFIED",
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
