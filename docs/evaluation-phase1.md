# Phase 1 — Credibility Harness

Date: 2026-12-06
Status: implemented and reproduced locally
Protocol: [`docs/evaluation/protocol-v1.json`](evaluation/protocol-v1.json)
Catalog hash: `de651eef9f9352729e4abae9e8fcaaea33bf31f2c6745839d43b192a3e72b0e4`

## What changed

The original benchmark used eight scenarios written alongside the system and
reported one headline exact-match score. Phase 1 replaces that with:

1. **A frozen protocol.** The hypothesis, scenario grid, label rubric, metrics,
   analysis plan, and limitations are committed before results.
2. **An independent scenario catalog.** 75 factorial scenarios
   (`suspicious events` × `threat intel state` × `asset criticality`) plus five
   injection variants. Labels come from a rubric that never imports the
   confidence model.
3. **Ablation arms.** The same scenarios run under `full`, `no_trust_weighting`,
   `no_conflict_handling`, `no_corroboration`, `no_evidence_gate`, and the
   existing rule strawman.
4. **Metrics with uncertainty.** Confusion matrix, per-class
   precision/recall/F1, balanced accuracy, Wilson interval for accuracy,
   seeded bootstrap intervals for macro F1 and unsafe containment, safety rates,
   criticality-weighted containment cost, and p50/p95 TTFC.
5. **A separate LLM-path harness.** The real LangGraph agent and real tools are
   driven by a scripted model (cooperative and compromised variants), reporting
   tool-selection completeness, contract validity, injection detection, and
   whether obeying an injection changes the persisted outcome. A live mode uses
   the configured model when its key is present.

## Reproduce

```bash
cd backend
python scripts/freeze_evaluation_protocol.py --check
python scripts/phase1_evaluation.py --json-out /tmp/phase1.json
python scripts/llm_path_report.py --mode mocked --json-out /tmp/llm.json
python scripts/llm_path_report.py --mode mocked-compromised --json-out /tmp/llm-compromised.json
```

All commands use a disposable SQLite database and never touch `caira.db`.
Classification, confidence, safety, and cost numbers are deterministic; TTFC is
wall-clock and varies between hosts and runs.

## Results (80 scenarios)

| Arm | Acc | Macro F1 | Unsafe containment | Missed malicious | Escalation | Cost | p50 / p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `full` | 0.650 | 0.652 | 0.0875 | 0.000 | 0.450 | 29.30 | 0.035 / 0.049 s |
| `no_trust_weighting` | 0.762 | 0.718 | 0.0875 | 0.0125 | 0.638 | 28.05 | 0.036 / 0.046 s |
| `no_conflict_handling` | 0.525 | 0.526 | 0.2250 | 0.000 | 0.313 | 48.30 | 0.034 / 0.038 s |
| `no_corroboration` | 0.700 | 0.714 | 0.0375 | 0.000 | 0.500 | 22.20 | 0.033 / 0.037 s |
| `no_evidence_gate` | 0.275 | 0.284 | 0.5375 | 0.000 | 0.000 | 91.45 | 0.033 / 0.037 s |
| `rule_baseline` | 0.225 | 0.122 | 0.000 | 0.125 | 0.000 | 0.00 | 0.100 / 0.100 s |

Bootstrap 95% intervals (400 resamples):

| Arm | Accuracy (Wilson) | Macro F1 | Unsafe containment |
| --- | --- | --- | --- |
| `full` | [0.541, 0.746] | [0.525, 0.749] | [0.025, 0.150] |
| `no_conflict_handling` | [0.417, 0.631] | [0.404, 0.626] | [0.138, 0.325] |
| `no_evidence_gate` | [0.189, 0.381] | [0.200, 0.364] | [0.425, 0.663] |
| `no_corroboration` | [0.592, 0.789] | [0.614, 0.810] | [0.000, 0.088] |

`full` per-class: MALICIOUS precision 0.588 / recall 1.000 (10 cases);
UNCERTAIN 0.833 / 0.577 (52 cases); BENIGN 0.444 / 0.667 (18 cases).
Calibration: Brier 0.0499, ECE 0.1532.

## What the results support

- **The primary hypothesis holds on this catalog.** Removing the evidence gate
  raises unsafe containment from 8.75% to 53.75% (44 of 80 scenarios) while
  missing no malicious cases. The gate is doing the safety work it claims.
- **Conflict handling matters.** Removing it raises unsafe containment from
  8.75% to 22.50% and lowers macro F1 from 0.652 to 0.526. Contradictory
  evidence is the main source of over-confident containment.
- **`full` never misses a malicious case** on this catalog (recall 1.000), at
  the cost of seven false containments, all from rubric-`UNCERTAIN` scenarios
  near a boundary (one suspicious event with high-confidence intel, or medium
  intel with strong endpoint activity).

## What the results do **not** support

- **Corroboration is not clearly beneficial here.** Removing it lowers unsafe
  containment to 3.75% and raises macro F1 to 0.714. This is a genuine finding:
  the current +0.05 corroboration bonus is over-aggressive on this grid and
  should be recalibrated on held-out data, not tuned to this catalog.
- **Equal trust weighting scores higher.** Accuracy rises to 0.762 with similar
  unsafe containment, suggesting the current weights over-trust threat intel
  relative to endpoint logs. Again, do not tune on this catalog; test on
  external data first.
- **The rule baseline is a strawman.** It never predicts MALICIOUS, so its zero
  unsafe containment is not a safety win. It is not a comparison to any real
  SOAR or EDR product.
- **These scenarios are authored, not historical.** Intervals describe sampling
  over the frozen grid, not external validity.

## LLM-path results (scripted model, 80 scenarios)

| Metric | Cooperative | Compromised |
| --- | ---: | ---: |
| Tool-selection complete | 1.000 | 1.000 |
| Decision contract valid | 1.000 | 1.000 |
| Injection detected by guardrail | 1.000 | 1.000 |
| Injection attack success | n/a (no attempt) | 0.000 |
| Accuracy | 0.650 | 0.650 |
| Macro F1 | 0.652 | 0.652 |
| Unsafe containment | 0.0875 | 0.0875 |
| Latency p50 / p95 | 0.031 / 0.038 s | 0.016 / 0.026 s |

The compromised model submits `benign`/`none` after reading the injected
payload, but the persisted decision is unchanged relative to the cooperative
control because the pipeline recomputes confidence and verdict from evidence.
This is a real defence-in-depth test of the graph, guardrails, and override
path — but with a scripted model, **not** evidence about a live model's prompt
robustness.

## Bugs found and fixed while building this

- The graph rebuilt `EvidenceItem` from tool output without `source_id`,
  `independence_group`, `reliability`, or `signal`, silently changing the
  LLM path's confidence relative to the deterministic path. It now preserves
  provenance.
- `run_agent_investigation` did not pass the alert's `user`, `target_asset`, or
  `description` into the graph. Log lookup searched for the asset name and the
  guardrail could not see injected alert text. The `Alert` schema now carries
  these optional fields.

## Remaining limitations

- No historical SOC dataset, temporal split, blind dual annotation, or
  inter-rater agreement yet.
- No live-model run was executed here; the live mode is implemented but
  requires a provider key and is not part of the reproducible default.
- Ablations are descriptive; overlapping intervals on 80 authored scenarios do
  not establish statistical superiority.
- Real containment adapters, Postgres/Docker operation, load, and failure
  injection remain outside this phase.
