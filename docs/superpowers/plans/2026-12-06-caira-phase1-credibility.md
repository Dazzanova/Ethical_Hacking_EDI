# CAIRA Phase 1 — Credibility Harness Implementation Plan

> **For the executing engineer:** Execute tasks in order. Every task ends with a
> testable state and a commit. Use the isolated interpreter
> `backend/.venv312/bin/python` and a disposable SQLite database
> (`DATABASE_URL=sqlite:////tmp/<name>.db`). Never point tests at `caira.db`.

**Goal:** Replace the eight hand-authored scenarios and single headline metric
with a pre-registered, reproducible evaluation harness that reports fair
ablations, calibrated classification metrics with confidence intervals, and a
separate LLM-path evaluation. This does **not** claim external validity; it makes
the existing claims measurable, comparable, and honest.

**Architecture:** Scenario specs become data (explicit telemetry), generated
from a factorial grid with an independent labelling policy. The deterministic
tool-based pipeline gains ablation variants. A metrics module computes
confusion matrices, per-class precision/recall/F1, Wilson and bootstrap
intervals, safety rates, cost, and latency percentiles. A separate LLM-path
harness exercises the real LangGraph agent with mocked tools (and optionally a
live model) and measures tool selection, contract validity, injection
resistance, and agreement with the deterministic path.

**Tech stack:** Python 3.12, SQLAlchemy, FastAPI, LangGraph/LangChain, pytest,
SQLite/Postgres-compatible migrations.

---

## Task 0 — Freeze the protocol

**Files:**
- Create: `docs/evaluation/protocol-v1.json`
- Create: `backend/scripts/freeze_evaluation_protocol.py`
- Create: `docs/evaluation-phase1.md`

**Steps:**
1. Define the frozen protocol payload: date, git commit, hypothesis, scenario
   catalog hash, label rubric, metrics, ablation arms, CI method, analysis plan,
   and explicit limitations.
2. Script computes the SHA-256 of the canonical scenario catalog and the current
   git commit, then writes the JSON file.
3. Run the script once and commit the artefact **before** looking at results.

**Verification:** `python scripts/freeze_evaluation_protocol.py --check` exits 0
when the catalog hash matches the committed protocol.

## Task 1 — Explicit telemetry scenarios and independent labels

**Files:**
- Modify: `backend/app/services/scenario_fixtures.py`
- Create: `backend/app/services/scenario_catalog.py`
- Test: `backend/tests/test_phase11_phase1_evaluation.py`

**Steps:**
1. Extend `plan_for_config` so a scenario may supply an explicit `telemetry`
   object (`suspicious_events`, `intel_state`, `intel_confidence`,
   `asset_criticality`, `asset_role`). Existing manipulation profiles keep
   working unchanged.
2. Create a factorial catalog: `suspicious_events` ∈ {0,1,3,5,8}, intel ∈
   {absent, benign-low, benign-high, malicious-medium, malicious-high},
   asset criticality ∈ {0.2,0.6,0.95}; add five injection-tagged variants.
   Deterministic IDs (`FAC-###`, `INJ-###`), fixed seed, no randomness at run time.
3. Implement `expected_label(telemetry)` as an **independent rubric**:
   - MALICIOUS: malicious intel confidence ≥ 0.75 **and** ≥3 suspicious events.
   - BENIGN: no malicious intel **and** ≤2 suspicious events.
   - UNCERTAIN: everything else.
   This rubric must not import or call `assess_evidence`.
4. Tests: catalog length, unique IDs, valid schema, label distribution covers
   all three classes, labelling does not depend on the confidence function.

**Verification:** pytest node for the catalog passes; printing the catalog shows
75 factorial + 5 injection scenarios.

## Task 2 — Ablation variants

**Files:**
- Modify: `backend/app/services/evidence_model.py`
- Modify: `backend/app/services/decision.py`
- Modify: `backend/app/services/decision_policy.py`
- Modify: `backend/app/services/investigation_tool_based.py`
- Create: `backend/app/services/ablation.py`
- Test: same phase-11 test file

**Steps:**
1. Add optional `enable_conflict` / `enable_corroboration` flags to
   `assess_evidence`; defaults preserve current behaviour.
2. Allow `resolve_action` / `resolve_verdict` / `classify_confidence` to accept
   an explicit `ConfidencePolicy` (default: active policy).
3. `ablation.py` defines arms: `full`, `no_trust_weighting`,
   `no_conflict_handling`, `no_corroboration`, `no_evidence_gate`
   (lower gate to uncertain threshold), `rule_baseline`.
4. `run_tool_based_investigation(..., variant="full")` builds the arm policy and
   passes the flags; decisions persist the arm's thresholds.
5. Tests assert each ablation changes the expected intermediate behaviour
   (e.g. conflict arm keeps a confidently wrong score; no-gate contains at 0.40).

**Verification:** pytest ablation tests pass; a quick script prints distinct
scores for the same evidence under each arm.

## Task 3 — Metrics with uncertainty

**Files:**
- Create: `backend/app/services/evaluation_metrics.py`
- Test: same phase-11 test file

**Steps:**
1. Implement:
   - confusion matrix and per-class precision/recall/F1, macro F1, balanced accuracy
   - Wilson 95% interval for accuracy
   - seeded percentile bootstrap 95% CI for macro F1 and unsafe-containment rate
   - safety: unsafe containment rate, missed-malicious rate, escalation rate,
     containment rate, weighted containment cost (criticality-weighted)
   - latency p50/p95 and audit/traceability means
2. Handle empty classes and zero denominators explicitly; return `None` rather
   than divide by zero.
3. Tests use a hand-computed 3×3 confusion matrix and assert exact metric values
   plus CI bounds ordering.

**Verification:** pytest metrics tests pass with hand-computed fixtures.

## Task 4 — Expanded evaluation runner and report

**Files:**
- Create: `backend/scripts/phase1_evaluation.py`
- Modify: `backend/app/services/evaluator.py` (accept an explicit scenario list)
- Modify: `backend/app/services/calibration.py` if needed for per-arm reports
- Modify: `docs/evaluation-results.md` after the run

**Steps:**
1. `run_evaluation_harness(..., scenarios=None, variant="full")` accepts an
   explicit scenario list; default remains the original eight.
2. Runner migrates a disposable DB, seeds demo telemetry, evaluates every arm on
   the frozen catalog, and writes JSON with per-scenario rows, metrics, and CIs.
3. Print a compact table: arm, accuracy, macro F1, unsafe containment, missed
   malicious, escalation, cost, p50/p95, CI.
4. Run it, record the real numbers (good or bad) in
   `docs/evaluation-results.md`, and explicitly separate authored-fixture
   results from external validity.

**Verification:** script exits 0; JSON parses; report numbers match a second run
byte-for-byte on the deterministic arms.

## Task 5 — LLM-path evaluation

**Files:**
- Create: `backend/app/services/llm_evaluation.py`
- Create: `backend/scripts/llm_path_report.py`
- Test: same phase-11 test file

**Steps:**
1. Implement a scripted LangChain chat model that calls the three investigation
   tools then submits a decision, so the real graph, tool binding, guardrails,
   and decision contract are exercised without network access. Include a
   "compromised" mode that obeys the injected payload.
2. Harness runs the production `run_agent_investigation` path over a fixed
   scenario subset, repeated N times, and reports: tool-selection completeness,
   decision-contract validity, injection-detection rate, injection-attack
   success rate, LLM-vs-computed verdict agreement, iterations, latency, and
   fallback count.
3. `--mode mocked` is the default and CI-safe. `--mode live` uses the configured
   model and is refused when the provider key is absent. Record the model ID and
   temperature in the output.
4. Tests assert the mocked path produces complete tool calls, zero contract
   violations, and zero injection success.

**Verification:** `python scripts/llm_path_report.py --mode mocked` exits 0 and
prints a complete metrics block.

## Task 6 — Full verification and documentation

**Files:**
- Modify: `README.md`, `docs/production-readiness.md`, `docs/evaluation-phase1.md`
- Modify: `docs/superpowers/plans/2026-12-05-caira-completion.md` if it tracks status

**Steps:**
1. Run the full backend suite with a disposable DB; record pass/skip/xfail.
2. Run the Phase 1 report and the LLM mocked report; save artefacts under
   `/tmp` and summarise in docs.
3. Run `alembic upgrade head` + `alembic check` on a disposable DB.
4. Document exactly what is still unmeasured: external datasets, live model
   behaviour, real adapters, operational scale.
5. Commit in logical units with conventional messages.

**Verification:** all commands exit 0; working tree clean; docs cite only
locally reproduced numbers.
