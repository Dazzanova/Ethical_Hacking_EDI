# CAIRA Phase 2 — Drift and Recalibration Implementation Plan

**Goal:** Add a deterministic drift stream, a safety-first recalibration fitter
with three feedback models, guardrails, and a report. Do not change production
defaults.

## Task 1 — Corroboration scale plumbing

- Add `corroboration_scale: float = 1.0` to `assess_evidence`; multiply the
  corroboration bonus by it. Defaults preserve current behaviour.
- Thread it through `run_tool_based_investigation` and
  `run_evaluation_harness`.
- Test: scale 0 removes the bonus, scale 1 reproduces the prior score.

## Task 2 — Drift stream

- Create `app/services/drift_evaluation.py`.
- Build deterministic rounds from `scenario_catalog.full_catalog()`.
- Implement transforms, label recomputation, unique IDs, and a stream hash.
- Test: same build twice yields the same hash; transforms change the intended
  telemetry; labels come from `expected_label`.

## Task 3 — Scoring and fitting

- `score_specs(db, specs, corroboration_scale)` runs the real tools and
  `assess_evidence` without persisting audit rows.
- `fit_policy(scored, feedback_labels)` searches thresholds and corroboration
  scale with the safety-first objective.
- `fit_feedback(scored, model)` builds oracle/noisy/biased label sets.
- `clip_policy(candidate, previous, max_delta=0.10)`.
- Tests: greedy objective prefers lower unsafe containment; clipping bounds
  movement; biased feedback drops non-escalated cases.

## Task 4 — Round evaluation and guardrails

- `evaluate_round(db, ...)` runs the full harness under a policy override and
  returns metrics plus calibration.
- `run_drift_evaluation(...)` loops rounds and arms, detects alarms, applies
  rollback, and returns a JSON-ready report.
- Tests: a forced alarm triggers rollback; metrics match a hand check on a
  tiny stream.

## Task 5 — Report and docs

- `scripts/drift_report.py` migrates a disposable DB, seeds, runs, writes JSON,
  and prints a per-round table.
- Create `docs/evaluation-drift.md` with methodology, stream hash, real results,
  and limitations.
- Run the full suite, the drift report, and Alembic check. Commit logically.
