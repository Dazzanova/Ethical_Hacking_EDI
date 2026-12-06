# Phase 2 — Temporal Drift and Recalibration

Date: 2026-12-06
Status: implemented and reproduced locally
Stream hash: `03c06d55dd075d0f1b6eb7e63bb8e4424b2f19f979eef463ae9da4c1afdac140`
Design: [`docs/superpowers/specs/2026-12-06-caira-drift-recalibration-design.md`](superpowers/specs/2026-12-06-caira-drift-recalibration-design.md)

## What this measures

The frozen Phase 1 catalog is replayed as six deterministic, time-ordered
rounds of 40 scenarios. Rounds 0–1 are calibration windows. Rounds 2–5 are
future windows with controlled drift:

| Round | Transform |
| --- | --- |
| 0 | original catalog |
| 1 | mild intel-quality degradation (0.10) |
| 2 | base-rate shift (at least 50% malicious) |
| 3 | intel-quality degradation (0.30, weak malicious intel flips benign) |
| 4 | alert-type shift (oversample malicious/alerting cases) |
| 5 | combined intel degradation + base-rate shift |

Before each future round, a policy is fitted walk-forward on everything seen so
far. Candidates vary the two thresholds and a corroboration scale in
{0.0, 0.5, 1.0}. The objective is safety-first: minimise unsafe containment,
then missed malicious, then maximise accuracy. Threshold movement is clipped to
±0.10 per round.

Three feedback models are compared:

- `oracle`: every calibration case carries its true label.
- `noisy`: blind labels flipped to another class with probability 0.15.
- `biased`: only cases the static policy escalated are reviewed.

Reproduce:

```bash
cd backend
python scripts/drift_report.py --json-out /tmp/drift.json
```

## Results (unsafe containment / accuracy)

| Round | Transform | Static | Oracle | Noisy | Biased |
| --- | --- | ---: | ---: | ---: | ---: |
| 2 | base-rate shift | 0.100 / 0.750 | 0.025 / 0.875 | 0.000 / 0.900 | 0.050 / 0.800 |
| 3 | intel degradation | 0.075 / 0.725 | 0.000 / 0.800 | 0.000 / 0.800 | 0.025 / 0.775 |
| 4 | alert-type shift | 0.125 / 0.775 | 0.025 / 0.900 | 0.000 / 0.750 | 0.025 / 0.875 |
| 5 | combined drift | 0.000 / 0.775 | 0.000 / 0.550 | 0.000 / 0.500 | 0.000 / 0.675 |

| Arm | Mean static unsafe | Mean recal unsafe | Mean static acc | Mean recal acc | Alarms | Rollbacks |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| oracle | 0.075 | 0.0125 | 0.756 | 0.781 | 1 | 0 |
| noisy | 0.075 | 0.0000 | 0.756 | 0.738 | 1 | 0 |
| biased | 0.075 | 0.0250 | 0.756 | 0.781 | 0 | 0 |

Fitted policies:

| Arm | Typical thresholds | Corroboration scale |
| --- | --- | --- |
| oracle | 0.30 / 0.80 → 0.30 / 0.85 | 0.5 then 0.0 |
| noisy | 0.30–0.35 / 0.85–0.95 | 0.0 |
| biased | 0.40 / 0.75 (default) | 0.0 |

## What the results support

- **Recalibration did not increase unsafe containment on any future round.**
  Across all three feedback arms, mean unsafe containment fell from 7.5% to
  0–2.5%, while accuracy stayed level or improved for oracle and biased.
- **Combined drift is detected.** Round 5 drops accuracy to 0.50–0.68 against a
  0.71 calibration baseline, and the alarm fires for oracle and noisy. No
  rollback was needed because unsafe containment did not rise; the alarm is
  doing its job as an early warning.
- **The corroboration bonus is consistently driven to zero** by the fitter,
  independently reproducing the Phase 1 finding that the current +0.05 bonus is
  over-aggressive on this catalog.
- **Feedback bias matters.** The biased arm only received 38 labels (the
  escalated subset), scored 0.842 accuracy on that subset, and learned almost
  nothing: it stayed at the default thresholds. A clean-looking feedback sample
  can be a misleading one.

## What the results do not support

- **Noisy feedback preserves safety but costs accuracy.** The noisy arm reaches
  zero future unsafe containment but has the weakest future accuracy (0.738)
  and 9 missed malicious cases during fitting. Safety-first fitting tolerates
  missed detections more than the prose might suggest; that trade-off needs an
  explicit product decision.
- **Rollback was not exercised end to end.** The alarm fired, but the rollback
  condition (future unsafe > static + 0.05) never triggered. Rollback logic is
  unit-tested, not demonstrated on this stream.
- **This is still the authored Phase 1 catalog.** Drift is simulated by
  transforming known scenarios. It is not historical SOC drift, and the stream
  was not pre-registered before implementation.
- **No production auto-tuning.** Fitted policies are evaluation artefacts; the
  production policy remains the default unless an operator applies a version
  explicitly.

## Remaining Phase 2 work

External historical data, a temporal split with blind dual annotation and
inter-rater agreement, and fair same-input baselines against real systems are
still not implemented. Those remain necessary before any claim of external
validity.
