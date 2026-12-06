# CAIRA Phase 2 — Local Drift and Recalibration Design

Date: 2026-12-06
Status: approved for implementation

## Goal

Measure whether CAIRA's adaptive recalibration remains safe under temporal
drift, and whether analyst feedback bias breaks it. The harness is local and
reproducible: it replays the frozen Phase 1 catalog as time-ordered rounds with
controlled drift.

This is an evaluation harness, not an autonomous production tuner. It does not
apply fitted policies to live traffic.

## Drift stream

- Six rounds. Rounds 0–1 are calibration windows; rounds 2–5 are future windows.
- Each round is a deterministic transformed slice of the frozen catalog.
- Transforms:
  1. `base_rate_shift`: oversample malicious scenarios.
  2. `intel_quality_degradation`: lower malicious intel confidence and flip
     some weak malicious intel to benign.
  3. `alert_type_shift`: oversample malicious/alerting scenarios.
  4. `combined_drift`: degrade intel and shift the base rate together.
- Expected labels are recomputed from the transformed telemetry using the
  Phase 1 independent rubric, never from the confidence model.
- The stream is hashed and reported, so a changed stream invalidates comparison
  with previously recorded results.

## Recalibration

- Candidates vary `uncertain_threshold`, `malicious_threshold`, and a
  `corroboration_scale` in {0.0, 0.5, 1.0}.
- Confidence is recomputed from cached tool evidence for each corroboration
  scale, so the fit does not reuse a single policy's confidence.
- Safety-first objective: minimise unsafe containment, then missed malicious,
  then maximise accuracy.
- Feedback arms:
  - `oracle`: every calibration case carries its true label.
  - `noisy`: blind labels flipped to another class with probability 0.15.
  - `biased`: only cases the static policy escalated (`UNCERTAIN`) are reviewed.
- Every arm starts from the default policy and the same calibration windows.

## Guardrails

- Threshold movement is clipped to ±0.10 per round; `malicious >= uncertain`.
- A drift alarm fires when future unsafe containment rises > 0.10 or accuracy
  drops > 0.10 versus the static calibration baseline.
- If an alarm fires and the recalibrated policy's future unsafe containment
  exceeds static by > 0.05, the policy rolls back to the previous one.
- Rollback is evaluated retrospectively and reported, not hidden.

## Reporting

Per round and arm: unsafe containment, missed malicious, accuracy, macro F1,
Brier/ECE, alarm, rollback, and the fitted policy. Static policy is the control.
The claim is "does not get worse", not "improves".

## Out of scope

External datasets, live models, real adapters, and production auto-apply.
