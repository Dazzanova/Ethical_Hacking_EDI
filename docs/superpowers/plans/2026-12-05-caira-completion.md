# CAIRA Completion Roadmap

> **For agentic workers:** execute phase by phase. Each phase must ship with tests and stay runnable on its own.

**Goal:** Turn CAIRA from a convincing demo into a system that actually does what its thesis claims: evidence-gated, confidence-aware, adaptive incident response with adversarial evaluation and auditable provenance.

**Architecture:** Keep the existing FastAPI + SQLAlchemy + LangGraph structure. Add domain services behind the existing API rather than rewriting. Evaluation must execute the real investigation pipeline; confidence must be calibrated and conflict-aware; audit must be event-sourced; adaptation must come from analyst feedback.

**Tech Stack:** Python 3.12, FastAPI, SQLAlchemy 2, Pydantic 2, LangGraph/LangChain, SQLite (Postgres optional), Next.js 16 / React 19.

---

## Phase 1 — Evaluation executes the real pipeline (keystone)

**Problem:** the harness reads `expected_confidence` from scenario config and never runs an investigation, so it cannot detect regressions.

- [x] Scenario telemetry fixtures (`scenario_fixtures.py`) that materialise logs, threat intel, and asset data per scenario.
- [x] Deterministic tool-based investigation (`investigation_tool_based.py`) that runs the three real tools through `InvestigationTransaction` and persists ToolCall → Evidence → Decision → Audit.
- [x] Evaluator runs that pipeline per scenario, creates isolated evaluation alerts, and computes metrics from persisted records.
- [x] `audit_completeness` from the real hash chain; `traceability` from present provenance nodes; `ttfc` measured; `blast_radius` derived from action + asset criticality.
- [x] Custom scenarios are executed (no more silent `expected_confidence` default).
- [x] Tests prove full provenance, isolation, metric derivation, and determinism of classification/confidence.

**Acceptance:** every CAIRA evaluation row has a matching evaluation alert with ≥3 tool calls, ≥3 evidence rows, 1 decision, ≥1 audit row, a valid chain, and a classification derived from computed confidence.

## Phase 2 — Calibrated, conflict-aware confidence

- [x] Evidence model with provenance: source id, independence group, timestamp, reliability.
- [x] Corroboration rule: N independent agreeing sources raise trust; same-source duplicates do not.
- [x] Conflict detection: contradictory strong evidence yields a conflict score and caps confidence.
- [x] Reliability report: Brier score / ECE / reliability bins over labelled outcomes.
- [x] Single threshold policy config consumed by decision engine, prompt, evaluator, and UI.

**Acceptance:** conflicting-evidence scenario produces a lower confidence than an equally strong agreeing scenario; calibration report is generated from stored decisions and expected labels.

## Phase 3 — Event-sourced investigation audit

- [x] Emit one hash-chained event per step: ALERT_INGESTED, NORMALIZED, TOOL_CALL, EVIDENCE_RECORDED, CONFIDENCE_COMPUTED, DECISION_FINALIZED, ACTION_SIMULATED.
- [x] Actor identity on every event (agent vs analyst vs system).
- [x] Traceability and completeness metrics read these events, not constants.
- [x] UI pipeline renders persisted events.

**Acceptance:** an investigation can be fully reconstructed from audit rows alone; deleting/altering any row fails chain verification.

## Phase 4 — Analyst feedback and adaptation

- [x] Tier-2 queue: list, claim, resolve with verdict + rationale.
- [x] Feedback stored as labels tied to decision and evidence.
- [x] Threshold/weight recalibration job with before/after metrics.
- [x] "Adaptive" becomes measurable: calibration improves across feedback rounds.

**Acceptance:** resolving an escalated incident changes the calibration dataset; a recalibration run produces a versioned policy and a metric delta.

## Phase 5 — Incident correlation and action policy

- [x] `Incident` entity; alerts correlate by entity + time window.
- [x] Action catalog with preconditions, required confidence, approval gates, reversibility.
- [x] Blast-radius computed from asset criticality and action scope.
- [x] Simulate-vs-execute interface with idempotency keys.

**Acceptance:** related alerts form one incident; high-impact actions require approval; repeated execution is idempotent.

## Phase 6 — Guardrails, scenario engine, identity

- [x] Treat alert/tool content as data (delimited prompt sections, injection detection).
- [x] Structured decision validation, token/cost budget, retry/fallback model.
- [x] Scenario schema + generator that produces runnable fixtures and adversarial perturbations.
- [x] Users, roles (analyst / Tier-2 / admin), actor stamping, per-action permissions.

**Acceptance:** injection attempt in alert fields cannot alter the decision contract; generated scenarios execute and are scored.

## Phase 7 — Production readiness

- [x] Alembic migrations; no `create_all` in production path.
- [x] Health/readiness endpoints, structured logs, per-investigation metrics/tracing.
- [x] Retention/PII policy, encryption at rest, secret management.
- [x] Postgres integration tests; SQLite remains dev-only.
- [x] Threat model, safety invariants, evaluation protocol, limitations in docs.

**Acceptance:** deployable with migrations, observable per investigation, documented safety guarantees.

## Phase 8 — Real action path and delivery hardening

- [x] Pluggable containment adapters: safe `dry_run` default and signed generic `webhook`.
- [x] Adapter selection, target derivation, external reference and error capture on executions.
- [x] Idempotency preserved before any external call; failures recorded, never crash the request.
- [x] Scenario fixtures override seeded telemetry and restore it, so evaluation matches the seeded app.
- [x] Checked-in reproducible evaluation report and regression test for seeded runs.
- [x] CI applies migrations and runs `alembic check`; environment example covers safety/ops variables.

**Acceptance:** containment stays simulated by default, real dispatch requires explicit flags and admin role, and evaluation results are reproducible from a seeded database.

## Phase 9 — Credential-bound authorization

- [x] `CAIRA_ROLE_KEYS` maps API keys to `admin`, `tier2`, or `analyst`.
- [x] Mutating requests are authenticated by the bound key; `X-Role` is ignored when binding is enabled.
- [x] Constant-time key comparison; keys are never logged, returned, or stored.
- [x] Production startup warns when role binding is absent.
- [x] Root safety banner reflects the live adapter and action settings.
- [x] Tests cover admin/analyst separation, spoofed headers, invalid keys, precedence, and legacy mode.

**Acceptance:** an analyst key cannot execute admin actions by sending `X-Role: admin`, and the shared-key header mode remains an explicit development fallback.


