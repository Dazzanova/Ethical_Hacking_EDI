# CAIRA

**Confidence-aware Adaptive Incident Response Agent** is an incident investigation and response platform for security operations teams. CAIRA combines evidence collection, deterministic confidence and decision policies, analyst governance, durable investigations, and an auditable response workflow. It is designed to assist operators—not to autonomously contain systems based on an LLM's judgment.

> [!IMPORTANT]
> **Containment is dry-run by default.** Real dispatch is disabled unless `CAIRA_ALLOW_REAL_ACTIONS=true`; it also requires the appropriate authenticated role, policy checks, and approval gates. Keep this disabled outside a deliberately configured and reviewed environment. See [production readiness](docs/production-readiness.md).

## Capabilities

- **Evidence-based investigation:** gathers log, asset-criticality, and threat-intelligence evidence; tracks provenance and trust; and keeps evaluation data isolated from operational records.
- **Deterministic decisions:** confidence thresholds and policy rules—not free-form model output—determine classifications and recommended actions. Threat intelligence contributes evidence but cannot independently authorize containment. High-severity technique signals can escalate an otherwise benign result to review; they do not promote it to malicious.
- **Durable asynchronous jobs:** the API acknowledges investigation requests with HTTP 202 and a job ID. A separate worker records state, progress, tool outcomes, partial evidence, retries, errors, and results in the application database. Database leases, bounded retry/backoff, timeouts, cancellation, and recovery support restart-safe execution. No Redis or message broker is required.
- **Operator identity and governance:** the Next.js backend-for-frontend (BFF) supports OIDC Authorization Code + PKCE. Individual operators receive database-backed sessions, role checks, CSRF protection, and short-lived, replay-protected backend assertions. Service credentials remain a separate authentication path.
- **Approval and containment controls:** action policy considers confidence, target criticality, reversibility, and blast radius. High-impact approvals are attributable to individual operators and enforce separation of duties. Dry-run and signed-webhook adapters are available.
- **Tamper-evident audit:** investigation, decision, approval, and action events are recorded in a SHA-256 hash chain with actor attribution and integrity verification.
- **Threat intelligence integration:** local deterministic data is the default. An optional AbuseIPDB provider has bounded requests, retries, freshness handling, circuit breaking, and explicit unavailable/no-match semantics.
- **Evaluation and analyst feedback:** includes scenario-based evaluation, ablations, drift and external-validity experiments, tier-2 feedback, and versioned policy recalibration. Evaluation runs do not enter the operational investigation queue or alter production policy automatically.
- **SOC interface and operations:** dashboards, alert ingestion, investigation timelines, evidence and decision views, correlated incidents, audit verification, evaluation, health/readiness endpoints, and structured logs.

## Architecture

```text
Operator browser
      │ same-origin session + CSRF
      ▼
Next.js BFF ── OIDC provider
      │ short-lived signed operator assertion
      ▼
FastAPI ─────────────── PostgreSQL (production) / SQLite (development)
  │ submit/status APIs                 │ durable job rows, evidence,
  │ RBAC, policy, audit                │ decisions, sessions, audit
  ▼                                    ▲
Investigation worker ──────────────────┘
  │ evidence tools, LangGraph investigation, deterministic decision policy
  └── local threat-intel provider or optional AbuseIPDB
```

The database is the durable job queue and source of truth. The API process accepts and serves requests; one or more independent workers claim jobs using database leases. Evaluation uses its isolated evaluation path rather than the operational queue. Production schema changes are managed with Alembic.

### Repository layout

| Path | Purpose |
|---|---|
| `backend/app/api/` | FastAPI routes, authentication dependencies, and operator session administration |
| `backend/app/agent/` | LangGraph investigation agent and tool orchestration |
| `backend/app/services/` | Investigation jobs, deterministic policy, audit, identity, containment, and integrations |
| `backend/app/worker.py` | Independent durable investigation worker entry point |
| `backend/migrations/` | Alembic schema history |
| `backend/tests/` | Backend, auth, job lifecycle, evaluation, and integration tests |
| `frontend/app/` | Next.js SOC interface, OIDC routes, and server-side BFF proxy |
| `frontend/lib/` | Session, OIDC, and API client utilities |
| `docs/` | Authentication, production, containment, and evaluation documentation |

## Run locally

### Requirements

- Python 3.12
- Node.js 20.9 or later and npm
- PostgreSQL for production-like local use; SQLite is supported for development and automated tests
- An OIDC provider and configured LLM credentials for live authenticated investigations

### 1. Configure the backend

```bash
cd backend
python3.12 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Edit `backend/.env` for your environment. Select the provider in `backend/config.yaml` and configure its server-side API key (`OPENAI_COMPAT_API_KEY` or `ANTHROPIC_API_KEY`). For local SQLite development, set `DATABASE_URL=sqlite:///./caira.db`. Do not commit `.env` files or put credentials in `NEXT_PUBLIC_*` variables.

Apply the schema, then start the API:

```bash
alembic upgrade head
set -a; . ./.env; set +a
uvicorn app.main:app --reload --port 8000
```

In a second terminal, from `backend/`, load the same environment and start the worker:

```bash
. .venv/bin/activate
set -a; . ./.env; set +a
python -m app.worker
```

The worker and API must use the same database. API documentation is at `http://localhost:8000/docs`; health and readiness are available at `/health` and `/ready`.

### 2. Configure and start the frontend

Configure the OIDC client and the frontend runtime variables described in [OIDC operator authentication](docs/oidc-operator-authentication.md). The provider must allow the exact redirect URI `http://localhost:3000/api/auth/callback`; use HTTPS outside local development. Keep the client secret, session signing secret, session-registry secret, and backend assertion secret server-side. The backend and BFF must share the registry/assertion secrets and matching assertion issuer/audience; use distinct secrets for separate purposes.

```bash
cd frontend
npm ci
npm run dev
```

Open `http://localhost:3000` and sign in through the configured identity provider. Role claims must be explicitly mapped to `analyst`, `tier2`, or `admin`; unknown identities and roles are rejected. See the OIDC guide for local environment setup and provider-specific behavior.

### Docker Compose

Configure a root `.env` with the LLM key, OIDC client settings, and runtime secrets described in [OIDC operator authentication](docs/oidc-operator-authentication.md). Compose uses PostgreSQL and runs Alembic migrations before the backend starts; the investigation worker is a separate service.

```bash
docker compose up --build
```

The frontend is served at `http://localhost:3000` and the API at `http://localhost:8000`. Follow service logs with:

```bash
docker compose logs -f backend investigation-worker
```

Stop services with `docker compose down`. Add `-v` only when you intentionally want to delete the persistent PostgreSQL volume.

A deterministic end-to-end smoke stack is also available. It uses disposable PostgreSQL and replaces only the LLM reasoning step with the deterministic test seam:

```bash
docker compose -f docker-compose.smoke.yml up --build \
  --abort-on-container-exit --exit-code-from smoke smoke
docker compose -f docker-compose.smoke.yml down -v
```

A passing smoke run prints `[smoke] PASS`.

## Investigation API

- `POST /api/incidents/{alert_id}/investigate` enqueues an investigation and returns **202 Accepted** with the job ID and status/result URLs. `Idempotency-Key` can be used to safely retry submission.
- `GET /api/investigation-jobs/{job_id}` returns lifecycle status, progress, tool states, partial evidence, and the result when available.
- `GET /api/investigation-jobs/{job_id}/result` returns the terminal result; it reports a conflict while the job is still running.
- `POST /api/investigation-jobs/{job_id}/cancel` cancels queued work or requests cancellation of running work at a safe boundary.
- `GET /api/incidents/{alert_id}/investigations/latest` returns the latest job for the UI to resume after a refresh.

The job lifecycle includes `QUEUED`, `RUNNING`, `SUCCEEDED`, `FAILED`, and `CANCELLED`. Retries are bounded. An expired worker lease allows safe recovery after a process restart; artifact writes and decision reconciliation are designed to prevent duplicate final evidence, decisions, or audit events. Evaluation jobs remain isolated from these operational endpoints.

## Authentication and safety

- Human operators authenticate with OIDC Authorization Code + PKCE through the Next.js BFF. The browser receives an opaque HTTP-only session cookie; provider tokens and backend credentials are not exposed to browser JavaScript.
- Backend sessions are database-backed and track expiry, role, activity, and revocation. Logout revokes the stored session; administrator role changes and deprovisioning invalidate existing sessions.
- State-changing browser requests require CSRF and same-origin checks. FastAPI validates short-lived signed assertions, issuer, audience, expiry, session state, role, and one-time assertion IDs. Caller-supplied actor/role headers are not identity sources.
- Service-to-service authentication remains separate from operator identity. Workers execute with service identity and preserve the investigation initiator separately from approvers and action executors.
- High-impact approvals require an authenticated operator and separation of duties. Critical-asset policy and approval requirements are documented in [containment candidates](docs/containment-candidates.md).
- On database unavailability, session validation and assertion acceptance fail closed. Local session revocation is not dependent on the identity provider being available.

See [OIDC operator authentication](docs/oidc-operator-authentication.md) and [production readiness](docs/production-readiness.md) for secrets, role mapping, deployment controls, limitations, and operational guidance.

## Threat intelligence

The default provider is local and deterministic. To use AbuseIPDB, configure `CAIRA_THREAT_INTEL_PROVIDER=abuseipdb` and set `CAIRA_ABUSEIPDB_API_KEY` only in the backend/worker runtime. Provider results are evidence, not decisions. `NO_MATCH` is not interpreted as benign; unavailable, malformed, timed-out, or rate-limited responses do not increase confidence. Local fallback is opt-in and is tagged in evidence. Evaluation remains on the local provider for reproducibility.

The integration applies bounded timeouts/retries, a per-process request budget, a circuit breaker, and observation-age handling. Rate-limit counters are per process, not shared across replicas. See the threat-intelligence section of this README's deployment configuration and the backend environment template for supported options.

## Evaluation and testing

Run backend checks from `backend/` using a disposable database URL. Tests create/drop schema objects; **never point them at a shared or production database**.

```bash
cd backend
DATABASE_URL=sqlite:////tmp/caira-tests.db .venv/bin/python -m pytest -q
DATABASE_URL=sqlite:////tmp/caira-migrations.db .venv/bin/alembic upgrade head
DATABASE_URL=sqlite:////tmp/caira-migrations.db .venv/bin/alembic check
```

Run frontend checks from `frontend/`:

```bash
cd frontend
npm ci
npm test
npx tsc --noEmit
npm run lint
npm run build
```

### PostgreSQL integration tests

The PostgreSQL suites exercise actual multi-process locking, assertion replay, worker leases, migrations, revocation, and rollback behavior. They are not equivalent to SQLite tests. Use an isolated, throwaway PostgreSQL database: the integration fixtures drop and recreate application tables.

With PostgreSQL available, configure a dedicated test database and set all three environment variables:

```bash
cd backend
export CAIRA_TEST_POSTGRES_URL='postgresql+psycopg://USER:PASSWORD@HOST:5432/CAIRA_TEST_DB'
export CAIRA_REQUIRE_POSTGRES_TESTS=1
export DATABASE_URL="$CAIRA_TEST_POSTGRES_URL"

alembic upgrade head
alembic check
alembic downgrade f1b2c3d4e5f6
alembic upgrade head
alembic check
python -m pytest -q tests/test_postgres_operator_session_migration.py
python -m pytest -q -rs \
  tests/test_investigation_jobs_postgres.py \
  tests/test_operator_sessions_postgres.py
```

`CAIRA_REQUIRE_POSTGRES_TESTS=1` makes missing or non-PostgreSQL test configuration fail closed rather than silently skipping the required suites. The GitHub Actions `postgres` job starts its own PostgreSQL 15 service, runs migrations before tests, and is isolated from the SQLite backend job.

## Configuration reference

Configuration is read from environment variables and `backend/config.yaml`. A complete backend template is provided at `backend/.env.example`; frontend OIDC settings are described in the [OIDC guide](docs/oidc-operator-authentication.md). Important settings include:

| Setting | Purpose |
|---|---|
| `DATABASE_URL` | SQLAlchemy database URL; SQLite for development, PostgreSQL for production |
| `OPENAI_COMPAT_API_KEY`, `ANTHROPIC_API_KEY` | Server-side model credentials for the configured agent provider |
| `CAIRA_OIDC_ISSUER`, `CAIRA_OIDC_CLIENT_ID`, `CAIRA_OIDC_CLIENT_SECRET` | OIDC issuer and confidential client settings for the frontend BFF |
| `CAIRA_OIDC_ROLE_CLAIM`, `CAIRA_OIDC_ROLE_MAP` | Explicit mapping from trusted provider claims to CAIRA roles |
| `CAIRA_SESSION_SECRET` | Frontend signing secret for session/transaction cookies |
| `CAIRA_SESSION_REGISTRY_SECRET` | Shared backend/BFF credential for private session-registry operations |
| `CAIRA_OPERATOR_ASSERTION_SECRET` | Shared backend/BFF key for short-lived operator assertions; keep distinct from other secrets |
| `CAIRA_OPERATOR_ASSERTION_ISSUER`, `CAIRA_OPERATOR_ASSERTION_AUDIENCE` | Expected issuer and audience for internal assertions |
| `CAIRA_ROLE_KEYS` | Role-bound service credentials for non-human API clients |
| `CAIRA_ALLOW_REAL_ACTIONS` | Explicit opt-in for real containment dispatch; default is false |
| `CAIRA_ACTION_ADAPTER`, `CAIRA_WEBHOOK_URL`, `CAIRA_WEBHOOK_SECRET` | Containment adapter and signed webhook configuration |
| `CAIRA_INVESTIGATION_MAX_ATTEMPTS`, `CAIRA_INVESTIGATION_TIMEOUT_SECONDS` | Worker retry and investigation time limits |
| `CAIRA_THREAT_INTEL_PROVIDER`, `CAIRA_ABUSEIPDB_API_KEY` | Threat-intelligence provider selection and optional provider credential |

Do not place secrets in source control, frontend build arguments, browser storage, or `NEXT_PUBLIC_*` variables. Generate distinct high-entropy values for session, registry, and assertion secrets. For the full variable list and defaults, see `backend/.env.example` and `docs/oidc-operator-authentication.md`.

## Documentation

- [OIDC operator authentication](docs/oidc-operator-authentication.md) — trust boundary, setup, roles, sessions, assertions, logout, and approval governance.
- [Production readiness](docs/production-readiness.md) — deployment requirements, safety invariants, and operations.
- [Containment candidates](docs/containment-candidates.md) — candidate lifecycle, approvals, and safety controls.
- [Evaluation results](docs/evaluation-results.md) — baseline evaluation and limitations.
- [Evaluation Phase 1](docs/evaluation-phase1.md) — frozen scenarios and ablation methodology.
- [Evaluation drift](docs/evaluation-drift.md) — time-ordered drift, recalibration, feedback bias, and rollback.
- [External evaluation](docs/evaluation-external.md) — external telemetry validity and limits.
- [Thesis chapter](docs/thesis/caira-thesis-chapter.md) — design, evaluation, and threats to validity.
