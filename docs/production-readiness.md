# CAIRA Production Readiness

This document records the deployment contract, safety invariants, evaluation
protocol, and known limitations for CAIRA. It is the reference for Phase 7 of
the completion roadmap.

## Deployment contract

- **Schema management:** Alembic is the only schema authority in production.
  `app.main` calls `create_all` only for local SQLite development, or when
  `CAIRA_AUTO_CREATE_SCHEMA=true` is explicitly set. Production startup runs:

  ```bash
  cd backend
  DATABASE_URL=postgresql+psycopg://user:pass@host/caira alembic upgrade head
  ```

- **Database:** PostgreSQL 15+ is required for production. SQLite remains
  supported for development, CI, and single-user demos. Production startup fails
  closed when the resolved database URL is SQLite or schema auto-creation is
  enabled.
- **Container:** the backend image applies `alembic upgrade head` before
  starting uvicorn. `docker-compose.yml` sets `CAIRA_ENV=production` and
  `CAIRA_AUTO_CREATE_SCHEMA=false`.
- **Verified deployment path (2026-12-06):** `docker compose build` produces the
  backend and frontend images. `docker compose up` applies the Alembic
  migrations against the compose-managed PostgreSQL 15, `/health` and `/ready`
  return `200`, a live `POST /api/evaluation/run` persists results, and the
  frontend serves its page. The opt-in
  `tests/test_phase7_production.py::test_postgres_migrations_apply` passes
  against the compose database.
- **Health:** `GET /health` is liveness. `GET /ready` checks `SELECT 1` and the
  presence of every required table, returning `503` when the schema is
  incomplete.
- **Observability:** `GET /api/telemetry` exposes per-investigation counters,
  p50/p95/max latency, and the most recent spans. Logs are JSON by default
  (`CAIRA_LOG_FORMAT=text` for human-readable output) and include `alert_id`,
  `actor`, `duration_ms`, and `event` fields.
- **Containment:** `GET /api/actions/adapters` reports the configured adapter
  and safety flags; `GET /api/actions/executions` lists recent attempts. The
  default adapter is `dry_run`; `webhook` performs a signed HTTPS POST and is
  only reachable when `CAIRA_ALLOW_REAL_ACTIONS=true`.

## Containment adapters

Execution keeps the existing confidence, approval, role, and allow-flag gates.
Before any external call the row is persisted as `PENDING` with its idempotency
key reserved; the final status is `EXECUTED`, `DRY_RUN`, `FAILED`, or `DENIED`.

The webhook body contains the execution id, idempotency key, alert id, action,
target, confidence, and approver. Every request carries
`X-CAIRA-Signature: sha256=<HMAC-SHA256(secret, body)>` and the idempotency key
header. URLs must use HTTPS outside localhost, redirects are refused, response
reads are capped, and only 5xx or connection failures are retried.

## Configuration and secrets

| Variable | Purpose | Default |
| --- | --- | --- |
| `DATABASE_URL` | Database connection | config.yaml / local SQLite |
| `CAIRA_ENV` | `development` or `production` | `development` |
| `CAIRA_AUTO_CREATE_SCHEMA` | Override create_all gating | unset |
| `CAIRA_API_KEY` | Optional shared service credential (legacy) | unset |
| `CAIRA_ROLE_KEYS` | `role=key` map for service-to-service identities | unset |
| `CAIRA_OPERATOR_ASSERTION_SECRET` | Shared BFF/backend HMAC key; minimum 32 bytes | unset |
| `CAIRA_OPERATOR_ASSERTION_ISSUER` / `_AUDIENCE` | Bind internal operator assertions to the BFF/API | `caira-web-bff` / `caira-api` |
| `CAIRA_ALLOWED_ORIGINS` | CORS allowlist | localhost:3000 |
| `CAIRA_ALLOW_REAL_ACTIONS` | Enable real containment | `false` |
| `CAIRA_ACTION_ADAPTER` | `dry_run` or `webhook` | `dry_run` |
| `CAIRA_WEBHOOK_URL` | HTTPS containment endpoint | unset |
| `CAIRA_WEBHOOK_SECRET` | HMAC signing secret | unset |
| `CAIRA_WEBHOOK_TIMEOUT` | Webhook timeout (seconds) | `5` |
| `CAIRA_WEBHOOK_RETRIES` | Retries on 5xx/connection errors | `2` |
| `CAIRA_RETENTION_DAYS` | Operational retention window | `90` |
| `CAIRA_LOG_FORMAT` | `json` or `text` | `json` |

Secrets are read from the environment only. `.env` files are for local use and
must never be committed. Rotate any key that has appeared in git history; the
current tracked files contain placeholders only.

## Authentication and authorization

Authentication middleware protects all `/api/*` routes, including sensitive reads; `/health`, `/ready`, and framework docs remain outside that API gate. Production startup fails closed unless either a valid operator-assertion secret or service role keys are configured. The supported browser identity is OIDC Authorization Code + PKCE through the Next.js BFF; see `docs/oidc-operator-authentication.md` for full setup and threat-model details.

- **Human operators:** the BFF validates OIDC issuer, audience, ID-token signature, state, nonce, and expiry. It maps trusted claims to an allowlisted role and issues a short-lived signed session cookie. Mutating proxy requests require same-origin and CSRF validation. FastAPI accepts only a short-lived signed assertion from the BFF and never trusts caller-supplied actor/role headers.
- **Service identities:** `CAIRA_ROLE_KEYS="admin=<key>,tier2=<key>,analyst=<key>"` remains available for trusted service-to-service clients. These actors are attributed as `service:<role>` and cannot approve human containment candidates.
- **Local development:** without configured keys, API calls receive analyst-only local identity. `X-Actor` and `X-Role` are ignored; there is no header-based privilege escalation.

The BFF's OIDC client secret, session signing secret, and assertion signing secret are runtime-only and must never be passed as `NEXT_PUBLIC_*` variables or Docker build arguments. Generate independent 32+ byte random session and assertion secrets and share the assertion secret only between the BFF and backend. OIDC sessions expire after 30 minutes. Logout clears the browser cookie; because sessions are stateless, a stolen cookie is not revoked immediately and remains valid only until expiry.

**Encryption at rest** is delegated to the database and volume layer: use
PostgreSQL with storage encryption (or a managed service with encryption
enabled) and encrypted backups. TLS terminates at the reverse proxy; do not
expose PostgreSQL or uvicorn directly to the internet.

## Retention and PII

- Audit records are immutable and retained permanently; the immutability layer
  rejects updates and deletes.
- Operational alerts and derived rows older than `CAIRA_RETENTION_DAYS` are
  eligible for purge. `GET /api/privacy/retention` reports the cutoff and
  counts without deleting anything; purging is an operator runbook action.
- `POST /api/privacy/redact` previews the redaction applied before logging or
  export. PII keys (`user`, `email`, `password`, tokens, …) become
  `[redacted]`; emails and secret-shaped strings in free text are replaced.

## Safety invariants

1. **The LLM never sets final confidence.** Confidence is recomputed from
   provenance-weighted evidence; the model's self-report is stored separately.
2. **Alert and tool content is data.** Untrusted fields are screened for
   injection markers (`ignore previous instructions`, role overrides, decision
   injection, secret exfiltration) and rendered inside an escaped
   `<alert_data>` block. A submitted decision is validated against a fixed
   schema before persistence; unknown keys are dropped and invalid values fall
   back to `uncertain`/`escalate`.
3. **Evidence gates action.** Actions declare a required confidence; below it
   they are denied. High-criticality and destructive actions require explicit
   approval. A severe endpoint technique in the uncertain band creates a
   containment candidate; only a named tier-2 or admin approval may override
   the malicious threshold, and that override is audited.
4. **Simulation is the default.** Real execution is disabled unless
   `CAIRA_ALLOW_REAL_ACTIONS=true`. Simulations and executions are idempotent
   by key, reversible where declared, and record blast radius.
5. **Audit is append-only and hash-chained.** Every investigation emits ordered
   events from ingestion through action, and the chain verifier must pass
   before completeness is claimed.
6. **Identity is cryptographically bound.** Browser roles come from validated OIDC claims and signed BFF assertions; service roles come from role-bound API keys. `X-Actor` and `X-Role` never grant identity or privilege.

## Threat model

Assets: alert data, tool output, investigation records, analyst verdicts, and
containment actions.

| Threat | Mitigation |
| --- | --- |
| Prompt injection in alert text or tool output | Delimited data section, injection screening, strict decision contract |
| Hallucinated or overconfident verdict | Computed confidence only; LLM confidence quarantined |
| Evidence poisoning / single-source bias | Trust weights, independence groups, corroboration bonus, conflict pull-to-0.5 |
| Over-broad containment | Confidence gate, approval gate, blast-radius calculation, simulation default |
| Adapter replay or duplicate side effects | Per-action idempotency keys reserved before the external call |
| Adapter exfiltration / SSRF | HTTPS-only outside localhost, no redirects, no embedded credentials, capped response |
| Adapter tampering | HMAC-SHA256 request signature and secret kept in environment |
| Audit tampering | Append-only triggers, hash chain verification |
| Privilege misuse | OIDC claim allowlist, signed operator assertions, service role keys, per-action permissions, and independent candidate approval |
| Role/actor spoofing via caller headers | Identity headers are ignored; the BFF signs verified OIDC identity and FastAPI verifies the assertion |
| Data leakage | API-key gate, CORS allowlist, PII redaction, retention policy |

Out of scope: host compromise, malicious database administrators, model
provider compromise, and supply-chain attacks on dependencies.

## Evaluation protocol

- The harness executes every `Scenario` row through the real tool pipeline
  (`log_lookup`, `threat_intel_lookup`, `asset_criticality_lookup`) and derives
  metrics from persisted `ToolCall`, `Evidence`, `Decision`, and audit records.
- Outcomes are compared with each scenario's `expected_result`; EGAR is the
  fraction of exact classification matches. False positives, audit
  completeness, traceability, time-to-first-conclusion, and blast radius are
  reported alongside.
- `docs/evaluation-phase1.md` adds a pre-registered 80-scenario factorial
  catalog, an independent label rubric, six ablation arms, confusion matrices,
  Wilson/bootstrap intervals, and criticality-weighted containment cost. It
  reports negative findings (for example, the current corroboration bonus is
  not clearly beneficial on that catalog) rather than only the demo result.
- `docs/evaluation-drift.md` replays the catalog as time-ordered rounds with
  injected drift and evaluates walk-forward recalibration under oracle, noisy,
  and biased analyst feedback, with drift alarms and bounded policy movement.
  Fitted policies are evaluation artefacts and are never auto-applied to
  production traffic.
- `docs/evaluation-external.md` runs the frozen policy over pinned OTRF Windows
  captures with manifest-only labels. It is a domain-shift test, not external
  validity beyond four credential-access simulations, and no policy is tuned on
  the external data.
- The baseline is an explicitly synthetic rule-based strawman; CAIRA results are
  labelled `synthetic: false` and `metric_source: executed_investigation_pipeline`.
- `GET /api/evaluation/calibration` reports Brier score, ECE, and reliability
  bins. `POST /api/feedback/recalibrate` searches thresholds against resolved
  analyst verdicts and reports before/after agreement. Applied versions are
  persisted in `confidence_policy_versions`, reloaded at startup, and can be
  listed or switched through `/api/evaluation/policy/versions`.
- Generated adversarial scenarios (`POST /api/scenarios/generate`) cover
  injection, misleading feeds, conflicting evidence, untrusted evidence,
  missing telemetry, corroborated malice, and high-value ambiguity.

## Known limitations

- The deterministic harness still omits prompt-following. A separate
  LLM-path harness (`scripts/llm_path_report.py`) drives the real graph and
  tools with a scripted cooperative/compromised model and reports tool
  selection, contract validity, and injection resistance. Live-model runs are
  opt-in and not part of the reproducible default, so live prompt robustness
  remains unmeasured here.
- Real containment is a signed webhook or the dry-run adapter; vendor EDR and
  firewall SDKs are intentionally out of scope.
- Policy recalibration persists applied versions and reloads them at startup;
  switching versions is admin-only.
- SQLite cannot enforce all PostgreSQL constraints. The opt-in
  `CAIRA_POSTGRES_URL` migration test has been run against the compose-managed
  PostgreSQL 15 and passes, but broader Postgres-only constraint coverage is
  still not exercised by the default suite.
- Threshold search is a coarse grid; it maximises agreement with accumulated
  labels and can overfit small feedback sets.
- External evaluation uses four attack-only OTRF LSASS captures. Benign windows
  are quiet post-attack tails, and the telemetry projection is lossy; no attack
  window received a containment recommendation without malicious intel, and
  malicious recall remains 0. The endpoint-severity floor (option B) is
  implemented: a reviewed high-severity technique can no longer be classified
  `BENIGN`, but this only raises the window to `UNCERTAIN` escalation and does
  not change the containment-recommendation policy. In the neutral arm this removed 19 silent-`BENIGN` attack windows
  at the cost of raising escalations from 8 to 28 of 55. A human-approved
  containment candidate now provides an explicit override path, but it has not
  been exercised against live endpoint telemetry or a production EDR. Decision
  record:
  `docs/superpowers/specs/2026-12-06-caira-endpoint-severity-policy-decision.md`.
