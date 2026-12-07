# CAIRA — Confidence-aware Adaptive Incident Response Agent

**CAIRA** is an AI-powered cybersecurity incident response and evaluation platform designed for Security Operations Centers (SOCs). 

It enforces an **evidence-gated reasoning architecture**: instead of taking immediate automated action on raw alerts, CAIRA annotates evidence with trust levels, calculates aggregated confidence scores, makes controlled decisions against strict safety thresholds, maintains a tamper-evident SHA-256 audit trail, and benchmarks agent reliability across adversarial evaluation scenarios.

> [!IMPORTANT]
> **Safety Guarantee**: Containment is simulation-first. The default adapter is
> `dry_run`, and real execution stays disabled unless `CAIRA_ALLOW_REAL_ACTIONS=true`
> **and** an admin role is supplied. Even then, every action must pass confidence,
> approval, criticality, and blast-radius gates. See
> [`docs/production-readiness.md`](docs/production-readiness.md).

---

## Key Features

1. **Evidence-Gated Reasoning Loop**:
   - **Log Lookup Tool**: Searches internal SIEM telemetry.
   - **Threat Intelligence Tool**: Queries global IP reputation & campaign feeds.
   - **Asset Criticality Tool**: Checks CMDB business impact and asset classification.

2. **Evidence Trust System**:
   - **VERIFIED** (Weight = 1.0): Verified Threat Intel feeds & signature DBs.
   - **CORROBORATED** (Weight = 0.6): Internal SOC logs & CMDB databases.
   - **UNTRUSTED** (Weight = 0.2): Unverified user reports or noisy telemetry.

3. **Deterministic Action Thresholds**:
   - $\text{Confidence} \ge 0.75 \longrightarrow$ **MALICIOUS** $\longrightarrow$ **SIMULATED CONTAINMENT**
   - $0.40 \le \text{Confidence} < 0.75 \longrightarrow$ **UNCERTAIN** $\longrightarrow$ **HUMAN ANALYST ESCALATION**
   - $\text{Confidence} < 0.40 \longrightarrow$ **BENIGN** $\longrightarrow$ **NO ACTION (MONITOR ONLY)**

4. **Cryptographic SHA-256 Audit Trail**:
   - Every reasoning step, tool call, and decision is linked in a block-by-block SHA-256 hash chain with live integrity verification.

5. **Adversarial Evaluation Harness**:
   - Keeps the original 8-scenario demo and adds a frozen 80-scenario factorial catalog plus 5 injection variants.
   - Runs six ablation arms on identical scenarios: full, no trust weighting, no conflict handling, no corroboration, no evidence gate, and the rule strawman.
   - Reports confusion matrices, per-class precision/recall/F1, Wilson and bootstrap intervals, unsafe containment, missed-malicious, escalation, weighted cost, and TTFC.
   - Separately exercises the real LLM graph with a scripted model (cooperative and injection-compromised) for tool selection, contract validity, and injection resistance.
   - Adds a walk-forward drift harness: six time-ordered rounds with injected base-rate, intel-quality, alert-type, and combined drift; safety-first recalibration under oracle, noisy, and biased analyst feedback; drift alarms and clamped/rollback policy changes.
   - Adds a pinned external-validity wave over four MIT-licensed OTRF Windows captures: 60-second windows, manifest-only labels, blocklist and neutral intel arms, and a per-capture breakdown. Fitted policies are never applied to external data.

6. **Tier-2 Feedback and Policy Recalibration**:
   - Analysts can claim and resolve escalated investigations, label outcomes, and preview a recalibration.
   - Applying a recalibration persists a new policy version with before/after metrics and reloads it at startup.

7. **Incident Correlation and Gated Containment**:
   - Alerts sharing an entity inside a correlation window are grouped into incidents.
   - Actions carry blast radius and reversibility, use idempotency keys, and dispatch through a `dry_run` or signed-webhook adapter.

8. **Guardrails and RBAC**:
   - Prompt-injection screening and delimited untrusted content blocks.
   - Decision-contract validation, investigation budget with graceful fallback.
   - Role permissions (`analyst`, `tier2`, `admin`, `agent`) with actor stamping on audit events.

9. **Provenance, Audit, and Operations**:
   - Event-sourced, hash-chained audit trail with actor and step ordering.
   - Structured logs, telemetry, `/health` and `/ready`, retention policy, and Alembic-managed schema.

---

## Application Structure

- `/dashboard`: SOC Incident Command Center with 9 top metrics, 7 distribution charts, and recent incidents feed.
- `/alerts`: Heterogeneous Alert Ingestion supporting JSON upload, paste, sample generator, and schema normalizer.
- `/investigate/[id]`: Step-by-step visual pipeline investigation with tool outputs and decision modal.
- `/evidence`: Evidence Explorer & Trust System with interactive Evidence Graph.
- `/reasoning`: Transparent math breakdown for Weighted Score vs Unweighted Score.
- `/decisions`: Decision Center with interactive confidence gauge & simulation safeguards.
- `/audit`: Cryptographic SHA-256 Audit Trail with live integrity verifier.
- `/incidents`: Correlated incidents with gated simulated/real containment and adapter status.
- `/tier2`: Tier-2 escalation queue, feedback labels, and persisted policy versions.
- `/evaluation`: Evaluation Harness running the 8-scenario demo and Baseline comparison.
- `/scenarios`: Adversarial Scenario Generator.
- `/reports`: Formatted CSV Report Exporters for Incidents, Audits, Evaluations, and Scenarios.

---

## Quick Start (Local Setup)

### Prerequisites
- **Python 3.12**
- **Node.js 18+** & npm

### 1. Start Backend Server (FastAPI)
```bash
cd backend
python3.12 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Apply the schema (recommended). SQLite dev also auto-creates it.
alembic upgrade head

# Start FastAPI server
uvicorn app.main:app --reload --port 8000
```
*Backend API docs available at:* `http://localhost:8000/docs`
*Readiness check:* `curl http://localhost:8000/ready`

### 2. Start Frontend App (Next.js)
```bash
cd frontend
npm install
npm run dev
```
*Frontend interface available at:* `http://localhost:3000`

### 3. Run the Test Suites
```bash
# Backend (uses a disposable database)
cd backend
DATABASE_URL=sqlite:////tmp/caira_test.db python -m pytest -q
DATABASE_URL=sqlite:////tmp/caira_migrations.db alembic upgrade head
DATABASE_URL=sqlite:////tmp/caira_migrations.db alembic check

# Frontend
cd frontend
npx tsc --noEmit
npm run lint
npm run build
```

---

## End-to-End Demo Flow

1. Open `http://localhost:3000` to view the **CAIRA Landing Page & System Architecture Map**. Browser API calls use a same-origin Next.js proxy; backend credentials stay server-side and caller-supplied role headers are not forwarded.
2. Click **Launch SOC Dashboard** to view live metrics and distributions.
3. Select incident **ALT-001 (Brute Force Attack)** and click **Start Investigation**.
4. Watch the 10-stage pipeline execute, inspect the 3 tool lookups, view trust tier badges, and examine the decision modal.
5. Navigate to **Audit Trail** and click **Verify Audit Integrity** to recompute SHA-256 hashes across all blocks.
6. Navigate to **Evaluation Harness** and click **Run Evaluation Suite** to compare CAIRA against the Baseline Agent.
7. Open **Incidents**, select a correlated incident, and simulate a containment action. The adapter status shows `dry_run` and real actions stay disabled unless the execution flag and admin role are both present.
8. Open **Tier-2** to claim an escalation, submit a feedback label, preview a threshold recalibration, and apply it as a persisted policy version.

---

## Documentation

- [`docs/thesis/caira-thesis-chapter.md`](docs/thesis/caira-thesis-chapter.md) — full thesis chapter: evidence-gated design, frozen evaluation method, bounded results, and threats to validity.
- [`docs/evaluation-results.md`](docs/evaluation-results.md) — original 8-scenario benchmark, calibration, and limitations.
- [`docs/evaluation-phase1.md`](docs/evaluation-phase1.md) — frozen 80-scenario catalog, six-arm ablation, uncertainty intervals, and LLM-path evaluation.
- [`docs/evaluation-drift.md`](docs/evaluation-drift.md) — time-ordered drift stream, safety-first recalibration, feedback-bias arms, alarms, and rollback limits.
- [`docs/evaluation-external.md`](docs/evaluation-external.md) — external OTRF telemetry, frozen labels, domain-shift results, and limits.
- [`docs/evaluation/protocol-v1.json`](docs/evaluation/protocol-v1.json) — pre-registered protocol and catalog hash.
- [`docs/production-readiness.md`](docs/production-readiness.md) — deployment contract, safety invariants, threat model, and operations.
- [`docs/containment-candidates.md`](docs/containment-candidates.md) — human-approved containment for severe uncertain endpoint signals: eligibility, API, audit, and safety.

## LLM Provider Configuration

CAIRA supports multiple LLM providers via `backend/config.yaml`. The active provider is set with `agent.provider`:

```yaml
agent:
  provider: bharatcode   # "anthropic" or "bharatcode"
  max_iterations: 15
  anthropic:
    model: claude-3-5-sonnet-20240620
  openai_compat:
    model: bharatcode:qwen36-35b-q6-256k-vision
    base_url: https://bharatcode.ai/api/model/v1
```

### Environment Variables

Copy `backend/.env.example` to `backend/.env` and set the required API key for your chosen provider:

| Variable | Required When | Description |
|---|---|---|
| `ANTHROPIC_API_KEY` | `provider: anthropic` | Anthropic API key for Claude models |
| `OPENAI_COMPAT_API_KEY` | `provider: openai_compat` | API key for any OpenAI-compatible provider (BharatCode, Groq, Together, OpenAI, local servers) |
| `DATABASE_URL` | optional | Overrides `database.url` from `config.yaml` |
| `CAIRA_API_KEY` | optional | Shared-key development mode; never expose this key to browsers |
| `CAIRA_ROLE_KEYS` | production | Required in production; comma-separated `role=key` map that binds every API request to a role. `X-Role` is ignored |
| `CAIRA_FRONTEND_API_KEY` | frontend runtime | Server-only credential forwarded by the Next.js API proxy; in production use a least-privilege key included in `CAIRA_ROLE_KEYS` |
| `CAIRA_UI_ACCESS_TOKEN` | production frontend | Required shared UI sign-in token; stored in an HTTP-only, same-site cookie after login. Use a high-entropy secret and rotate it regularly. |
| `CAIRA_FRONTEND_ROLE` | frontend runtime | Development proxy role header (defaults to `analyst`); ignored by backend when role-bound credentials are configured |
| `CAIRA_BACKEND_URL` | frontend runtime | Backend origin for the server-side API proxy (Compose default `http://backend:8000`) |
| `CAIRA_ALLOWED_ORIGINS` | optional | Comma-separated CORS allowlist (default `http://localhost:3000`) |
| `CAIRA_SEED_DEMO_DATA` | optional | Seed demo data on startup (`true` by default); evaluations are never run automatically |
| `CAIRA_ENV` | optional | `production` enables strict startup checks |
| `CAIRA_AUTO_CREATE_SCHEMA` | optional | Disable Alembic-managed schema shortcuts; keep `false` in production |
| `CAIRA_ALLOW_REAL_ACTIONS` | optional | Enables real containment dispatch; default `false` |
| `CAIRA_ACTION_ADAPTER` | optional | `dry_run` (default) or `webhook` |
| `CAIRA_WEBHOOK_URL` | webhook adapter | HTTPS endpoint receiving signed action payloads |
| `CAIRA_WEBHOOK_SECRET` | webhook adapter | HMAC-SHA256 signing secret |
| `CAIRA_WEBHOOK_TIMEOUT` / `CAIRA_WEBHOOK_RETRIES` | optional | Timeout seconds (default `5`) and retries on 5xx (default `2`) |
| `CAIRA_MALICIOUS_THRESHOLD` / `CAIRA_UNCERTAIN_THRESHOLD` | optional | Policy thresholds (defaults `0.75` / `0.40`) |
| `CAIRA_TRUST_WEIGHT_VERIFIED` / `_CORROBORATED` / `_UNTRUSTED` | optional | Trust weights (defaults `1.0` / `0.6` / `0.2`) |
| `CAIRA_LOG_LEVEL` / `CAIRA_LOG_FORMAT` | optional | Logging controls; logs are JSON unless `CAIRA_LOG_FORMAT=text` |
| `CAIRA_RETENTION_DAYS` | optional | Operational retention window (default `90`) |

The app will **fail fast** at startup if the required API key for the configured provider is missing — no silent fallbacks. Production backend startup fails closed unless PostgreSQL, Alembic-managed schema, and `CAIRA_ROLE_KEYS` are configured; the frontend proxy is unavailable unless `CAIRA_UI_ACCESS_TOKEN` is set. For Compose, provide role keys, set `CAIRA_FRONTEND_API_KEY` to the least-privilege frontend credential (for example an analyst key), and configure a high-entropy UI token. Do not put backend credentials in `NEXT_PUBLIC_*` variables or Docker build arguments. This is a shared-token access gate, not per-user SSO; use OIDC for multi-user deployments.

### Switching Providers

1. Edit `backend/config.yaml` and set `agent.provider` to your desired provider.
2. Set the corresponding environment variable.
3. Restart the backend server.
