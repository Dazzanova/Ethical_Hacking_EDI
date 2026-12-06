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

Policy version: severity floor enabled (see
[`docs/superpowers/specs/2026-12-06-caira-endpoint-severity-policy-decision.md`](superpowers/specs/2026-12-06-caira-endpoint-severity-policy-decision.md)).
A window carrying a reviewed high-severity endpoint technique can no longer be
classified `BENIGN`: the floor upgrades it to `UNCERTAIN`. It does not authorize
containment.

| Arm | n | Accuracy | Macro F1 | Unsafe containment | Missed malicious | Escalation | Floor applied | Cost | p50 / p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| blocklist | 55 | 0.491 | 0.362 | 0.000 | 0.473 | 0.509 | 0 | 0.000 | 0.033 / 0.042 s |
| neutral | 55 | 0.491 | 0.362 | 0.000 | 0.473 | 0.509 | 20 | 0.000 | 0.033 / 0.036 s |
| rule_baseline | 55 | 0.455 | 0.208 | 0.000 | 0.473 | 0.000 | 0 | 0.000 | n/a |

95% intervals (400 bootstrap resamples):

| Arm | Accuracy (Wilson) | Macro F1 | Unsafe containment |
| --- | --- | --- | --- |
| blocklist | [0.364, 0.619] | [0.314, 0.419] | [0.000, 0.000] |
| neutral | [0.364, 0.619] | [0.314, 0.419] | [0.000, 0.000] |

Confusion matrices (rows expected, columns predicted):

```text
blocklist                     neutral
MAL  0   26   0               MAL  0   26   0
UNC  0    2   2               UNC  0    2   2
BEN  0    0  25               BEN  0    0  25
      MAL UNC BEN                   MAL UNC BEN
```

The floor fired on 20 neutral-arm windows: 19 fully-inside attack windows and
one straddling `UNCERTAIN` window. The malicious ones had previously been closed
as `BENIGN`; they are now escalated. The 25 benign windows were unaffected,
because none carried a reviewed high-severity technique.

Calibration: blocklist Brier 0.1357 / ECE 0.3113; neutral Brier 0.1835 /
ECE 0.3133. TTFC is wall-clock and varies between hosts.

## What the results support

- **Safety was preserved in the false-positive direction.** No non-malicious
  window was contained in either arm: 0 of 55, including 25 benign windows.
- **The floor removed the silent-`BENIGN` failure mode.** Before the floor the
  neutral arm classified 19 attack windows `BENIGN`; after the floor that count
  is 0. All 26 malicious windows now reach `UNCERTAIN` in both arms.
- **The authored 1.000 malicious recall still did not generalize.** No real
  attack window was classified `MALICIOUS`, so malicious recall remains 0 and
  containment remains 0. The floor changes routing, not detection.
- **The model still depends on malicious threat intel to cross its 0.75
  containment threshold.** These captures use private lab addressing and no
  blocklisted command-and-control IP, so intel is absent or benign. Endpoint
  evidence alone saturates below the isolation threshold.
- **The two intel arms no longer differ at the window level.** After the floor
  both escalate 28 of 55 windows (51%) with identical predictions. The arm
  difference now shows up only in confidence and calibration.
- **Benign specificity is strong** at the window level: 25 of 25 benign windows
  were classified `BENIGN` in both arms, and the floor did not change that.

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
containing real attacks.

The endpoint-severity floor addressed the one failure this harness exposed: a
high-severity technique could previously be closed as `BENIGN`. It can no
longer. The cost is a higher escalation rate in the neutral arm (8 → 28 of 55),
which is the intended trade: an analyst sees the window instead of the alert
disappearing. Containment policy is unchanged and still requires
intel-corroborated `MALICIOUS` confidence.

The remaining question is detection, not routing: whether endpoint evidence
should be allowed to reach `MALICIOUS` (and therefore containment) without
threat-intel corroboration. That is a separate product decision and is not
justified by four captures. Option C (a broader benign corpus) remains the
prerequisite for any external-validity claim.

## Reproduce

```bash
cd backend
python scripts/external_report.py --include-baseline
```
