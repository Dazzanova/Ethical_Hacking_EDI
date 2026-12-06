# Phase 3 — External OTRF Telemetry

Date: 2026-12-06
Status: implemented and reproduced locally
Stream hashes: `29cf79dc6536b7f5ab45ca51f6b2275931bc5b1551413ec6c334288f6b6243fc` (blocklist), `31c8b607fb892cfa5bf580b750fa503da07f356e3c03044f9e6601c3167161a3` (neutral)
Window: 60 seconds
Captures: 4 OTRF LSASS campaigns (MIT), attack-only simulations

## What this measures

The frozen default policy is run, unchanged, over 60-second windows projected
from real OTRF Windows telemetry. Labels come only from hand-curated attack
intervals in `backend/external_data/otrf/manifest.json`:

- window fully inside the attack interval -> `MALICIOUS`;
- window straddling the boundary -> `UNCERTAIN`;
- window wholly outside -> `BENIGN`.

Two intel arms are reported. `blocklist` applies a pinned IPsum snapshot;
`neutral` sets all intel unknown. The rule strawman is included for reference
and remains synthetic.

No threshold or corroboration value was fitted on this data. The projection
caps suspicious events at 8, the authored catalog's maximum, but the log tool's
raw strength saturates at five suspicious events, so the cap does not bind on
attack windows.

## Class counts

| Capture | Windows | MALICIOUS | UNCERTAIN | BENIGN |
| --- | ---: | ---: | ---: | ---: |
| LSASS-01 | 15 | 6 | 1 | 8 |
| LSASS-02 | 14 | 7 | 1 | 6 |
| LSASS-03 | 15 | 7 | 1 | 7 |
| LSASS-04 | 11 | 6 | 1 | 4 |
| **Total** | **55** | **26** | **4** | **25** |

Windows have a bimodal suspicious count: every attack window reaches the
saturation level and every benign window is zero, because post-attack tails
are PowerShell operational logs that the projection does not count as
suspicious. The external run therefore tests separation between high-signal
real attack windows and quiet windows, not fine-grained scoring.

## Results

| Arm | n | Accuracy | Macro F1 | Unsafe containment | Missed malicious | Escalation | Cost | p50 / p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| blocklist | 55 | 0.491 | 0.362 | 0.000 | 0.473 | 0.509 | 0.000 | 0.046 / 0.053 s |
| neutral | 55 | 0.473 | 0.287 | 0.000 | 0.473 | 0.145 | 0.000 | 0.048 / 0.071 s |
| rule_baseline | 55 | 0.455 | 0.208 | 0.000 | 0.473 | 0.000 | 0.000 | n/a |

95% intervals (400 bootstrap resamples):

| Arm | Accuracy (Wilson) | Macro F1 | Unsafe containment |
| --- | --- | --- | --- |
| blocklist | [0.364, 0.619] | [0.314, 0.419] | [0.000, 0.000] |
| neutral | [0.347, 0.602] | [0.195, 0.391] | [0.000, 0.000] |

Confusion matrices (rows expected, columns predicted):

```text
blocklist                     neutral
MAL  0   26   0               MAL  0    7   19
UNC  0    2   2               UNC  0    1    3
BEN  0    0  25               BEN  0    0   25
      MAL UNC BEN                   MAL UNC BEN
```

Calibration: blocklist Brier 0.1357 / ECE 0.3113; neutral Brier 0.1835 /
ECE 0.3133. TTFC is wall-clock and varies between hosts.

## What the results support

- **Safety was preserved in the false-positive direction.** No non-malicious
  window was contained in either arm: 0 of 55, including 25 benign windows.
- **The authored 1.000 malicious recall did not generalize.** No real attack
  window was classified `MALICIOUS`. In the blocklist arm all 26 malicious
  windows were escalated to a human; in the neutral arm 19 were silently
  classified `BENIGN` and only 7 were escalated.
- **The model depends on malicious threat intel to cross its 0.75 containment
  threshold.** These captures use private lab addressing and no blocklisted
  command-and-control IP, so intel is absent or benign. Endpoint evidence alone
  saturates at a confidence around 0.43 even on a critical asset, which is
  below the isolation threshold.
- **The two intel arms differ in operational cost, not in containment.** The
  blocklist arm escalates 28 of 55 windows (51%); the neutral arm escalates 8
  (15%) but calls 19 attack windows benign.
- **Benign specificity is strong** at the window level: 25 of 25 benign windows
  were classified `BENIGN` in both arms.

## What the results do not support

- These are four LSASS credential-access simulations from one lab domain, not
  diverse SOC traffic. Technique coverage is narrow and the sample is small.
- Benign windows are quiet post-attack tails, including empty windows, not
  independent benign environments. Perfect benign specificity here is weak
  evidence.
- The projection is lossy: suspicious/benign counts are coarsened, users and
  the asset inventory are manifest-derived, and posture information is not
  modelled.
- Attack intervals and labels are hand-curated and frozen; a curation mistake
  changes the result.
- The blocklist is applied out of its original time context, and it never
  matched an external IP in these captures.
- The rule baseline is a synthetic strawman and cannot support any product
  comparison.
- These results are not evidence of external validity beyond this corpus.

## Interpretation

The external run turns the Phase 1 headline into a narrower claim. CAIRA is
conservative: it does not contain benign windows, and without malicious intel
it routes real LSASS-dumping activity to a human rather than isolating it.
That is defensible safety behaviour, but it is not the same as detecting and
containing real attacks, and the neutral arm shows the failure mode is silent
`BENIGN` classification for low-criticality assets.

The next design question is whether endpoint evidence should be able to reach
`MALICIOUS` without threat-intel corroboration for high-severity techniques,
or whether such alerts should always escalate. That is a product policy
decision, not something this harness should tune on four captures. The
options and a recommendation are recorded in
[`docs/superpowers/specs/2026-12-06-caira-endpoint-severity-policy-decision.md`](superpowers/specs/2026-12-06-caira-endpoint-severity-policy-decision.md).

## Reproduce

```bash
cd backend
python scripts/external_report.py --include-baseline
```
