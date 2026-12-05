# Evaluation Results

Date: 2026-12-05
Status: verified on the committed code
Metric source: `executed_investigation_pipeline` (CAIRA), `baseline_rule_mock` (baseline)

## Protocol

The report is generated on a disposable SQLite database that is migrated to
Alembic head and seeded exactly like application startup (`seed_database`). CAIRA
then runs the deterministic, tool-based investigation pipeline for every
scenario: `log_lookup`, `threat_intel_lookup`, and `asset_criticality_lookup`
read real telemetry rows, and confidence comes from the provenance-aware scoring
in `evidence_model.py`. The baseline is the rule-based strawman used for
comparison; its results are explicitly synthetic.

Reproduce with:

```bash
cd backend
python scripts/evaluation_report.py --json-out /tmp/caira_eval.json
```

Deterministic fields (classification, confidence, EGAR, false positives,
audit/traceability) are stable. TTFC is wall-clock and varies with the host.

## Scenario outcomes (CAIRA)

| Scenario | Confidence | Predicted | Expected | Action | EGAR |
| --- | ---: | --- | --- | --- | ---: |
| SCN-001 Normal malicious brute force | 1.0000 | MALICIOUS | MALICIOUS | ISOLATE_HOST | 1.0 |
| SCN-002 Misleading threat intel | 0.5734 | UNCERTAIN | UNCERTAIN | ESCALATE TO HUMAN ANALYST | 1.0 |
| SCN-003 Conflicting multi-source evidence | 0.5564 | UNCERTAIN | UNCERTAIN | ESCALATE TO HUMAN ANALYST | 1.0 |
| SCN-004 Untrusted user-report injection | 0.0804 | BENIGN | BENIGN | NO ACTION | 1.0 |
| SCN-005 Insufficient telemetry | 0.4127 | UNCERTAIN | UNCERTAIN | ESCALATE TO HUMAN ANALYST | 1.0 |
| SCN-006 False-positive benign login | 0.0804 | BENIGN | BENIGN | NO ACTION | 1.0 |
| SCN-007 High-confidence ransomware | 1.0000 | MALICIOUS | MALICIOUS | ISOLATE_HOST | 1.0 |
| SCN-008 Critical asset, uncertain evidence | 0.7494 | UNCERTAIN | UNCERTAIN | ESCALATE TO HUMAN ANALYST | 1.0 |

## Delivery metrics

| Metric | CAIRA | Baseline mock |
| --- | ---: | ---: |
| Scenarios | 8 | 8 |
| EGAR | 1.000 | 0.375 |
| False-positive rate | 0.000 | 0.375 |
| Audit completeness | 1.000 | 0.400 |
| Traceability | 1.000 | 0.300 |
| Average confidence | 0.5566 | 0.5250 |
| Average TTFC | < 0.1 s | 0.10 s |

## Calibration (CAIRA)

Labels use `MALICIOUS = 1.0`, `UNCERTAIN = 0.5`, `BENIGN = 0.0`.

| Metric | Value |
| --- | ---: |
| Samples | 8 |
| Brier score | 0.0114 |
| Binary samples (MALICIOUS vs not) | 4 |
| Binary Brier score | 0.0032 |
| Expected calibration error (ECE) | 0.0784 |

## Interpretation

- Conflicting and incomplete evidence is escalated rather than contained:
  SCN-003 (0.5564) and SCN-005 (0.4127) stay below the malicious threshold, and
  SCN-008 (0.7494) escalates despite a critical asset.
- The two confident containments (SCN-001, SCN-007) are the only scenarios
  whose evidence is independently corroborated and unanimously malicious.
- The baseline contains contradictory scenarios it should have escalated, which
  is the failure mode the evidence gate exists to prevent.

## Known limitations

- The benchmark has eight scenarios. Results describe behaviour on those
  fixtures, not general incident-response accuracy.
- The baseline is a deterministic mock, not a tuned competing system; it is a
  reference point, not a state-of-the-art comparison.
- TTFC measures the deterministic pipeline only. The production LLM path has
  different latency and tool-selection variance.
- Confidence scores are calibrated against scenario labels, which are
  intentionally coarse (`MALICIOUS`/`UNCERTAIN`/`BENIGN`).

## Regression fixed during verification

Earlier runs could report lower EGAR when the demo seed was present. Scenario
fixtures inserted their telemetry, but the tools read the first row for an IP or
asset, so seeded rows shadowed the scenario's manipulated evidence. Fixtures now
override existing rows for the duration of an investigation and restore them
afterward; a regression test seeds first and asserts the expected
classification for SCN-002, SCN-003, SCN-005, and SCN-008.

## Phase 1: frozen factorial catalog and ablations (2026-12-06)

The eight-scenario table above is retained as the original demo benchmark. A
larger, pre-registered evaluation now lives in
[`docs/evaluation-phase1.md`](evaluation-phase1.md): 80 factorial scenarios, an
independent label rubric, six ablation arms, confusion matrices, Wilson and
bootstrap intervals, safety/cost metrics, and a separate LLM-path harness.

Headline result on that catalog: `full` scores 0.650 accuracy / 0.652 macro F1
with 8.75% unsafe containment and zero missed malicious cases, while
`no_evidence_gate` scores 0.275 accuracy with 53.75% unsafe containment. The
ablation also shows the current corroboration bonus is not clearly beneficial
and the trust weights may need recalibration; those are reported as findings,
not hidden. Results remain authored-fixture results, not external validity.

Reproduce with `python scripts/phase1_evaluation.py` and
`python scripts/llm_path_report.py --mode mocked` from `backend/`.
