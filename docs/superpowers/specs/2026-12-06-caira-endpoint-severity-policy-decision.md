# Decision record: endpoint severity without threat-intel corroboration

Status: **Accepted — option B implemented and validated (2026-12-06).**

Date: 2026-12-06
Related: `docs/evaluation-external.md`, `docs/evaluation-phase1.md`,
`backend/app/services/confidence_policy.py`,
`backend/app/services/evidence_model.py`

## Context

CAIRA classifies confidence into three bands using the frozen default policy:

| Confidence | Classification | Action |
| --- | --- | --- |
| `>= 0.75` | `MALICIOUS` | simulated containment |
| `0.40 – 0.75` | `UNCERTAIN` | human escalation |
| `< 0.40` | `BENIGN` | no action |

On the Phase 1 authored catalog this produced 1.000 malicious recall with
bounded unsafe containment. The Phase 3 external run over four OTRF LSASS
captures broke that headline:

- 0 of 26 real attack windows were classified `MALICIOUS` in either intel arm;
- unsafe containment stayed at 0, including 25 benign windows;
- the `neutral` arm silently classified **19 of 26** attack windows `BENIGN`;
- the `blocklist` arm escalated **28 of 55** windows to a human.

The mechanism is structural, not a tuning error. With private lab addressing
there is no malicious intel, so the endpoint log source plus asset criticality
saturates below the containment threshold (about 0.43 even on a critical
asset). The model needs either more independent evidence or a policy that
treats a severe technique differently from a low-signal anomaly.

## The question

Should a high-severity endpoint technique be allowed to reach `MALICIOUS`
without threat-intel corroboration, or must such activity always be routed to a
human?

This is a product risk decision. It is **not** something the external harness
should optimise; fitting it on four captures would manufacture a result.

## Options

### A. Status quo — intel required for containment

Keep both thresholds unchanged. Endpoint-only evidence can never contain.

- Pro: zero false containment; simplest; no new failure surface.
- Con: the neutral arm shows a real silent-failure mode. A critical asset can
  be labeled `BENIGN` while LSASS is being dumped, because the confidence sits
  below the benign threshold boundary only by accident of weights.
- Con: safety behaviour depends on intel availability, which is exactly what
  fails in isolated or novel environments.

### B. Escalation floor for high-severity techniques — recommended now

If a window contains a high-severity endpoint signal (for example LSASS
access/dump, credential dumping, or another declared technique), the
classification may **never be `BENIGN`**; the minimum is `UNCERTAIN`.

Auto-containment still requires `MALICIOUS` confidence, so intel corroboration
is still needed to isolate automatically.

- Pro: directly removes the observed silent-`BENIGN` failure mode.
- Pro: it is a one-way safety floor, not a re-fit; no threshold is tuned on
  external data.
- Pro: cost is bounded — the blocklist arm already escalates 51% and
  containment stays at 0 unsafe.
- Con: escalation volume rises, including for benign administrative activity
  that resembles a technique.
- Con: needs a reviewed, versioned technique list; a false high-severity tag
  now forces a human review.

### C. Lower the containment threshold when technique is severe and asset is critical

Allow `MALICIOUS` from endpoint evidence alone on critical assets.

- Pro: would have auto-contained attack windows in this corpus (~26), which is
  what "incident response" implies.
- Con: there is no independent benign corpus containing LSASS-adjacent admin
  activity. The 25 benign windows here are quiet tails, so they cannot bound
  false containment for this rule.
- Con: unsafe containment is the most expensive error in the system. Lowering
  the threshold on one narrow attack-only corpus is exactly the overfit
  Phase 3 was built to avoid.

### D. Human-approved containment candidate

Raise severe endpoint signals to a distinct "containment candidate" state that
requires a one-click human approval, instead of either auto-contain or plain
escalation.

- Pro: preserves the human gate while reducing time-to-containment.
- Con: new state, approval workflow, audit semantics, and tests; larger change
  than B.
- Con: still not measurable without benign admin telemetry.

## Recommendation

Adopt **B now**, and treat **D** as a later product increment once a benign
corpus with administrative LSASS-like activity exists. Do not adopt C on the
current evidence.

Concretely, B means:

1. Introduce a reviewed, versioned `high_severity_techniques` set (starting
   with LSASS access/memory dump indicators) that is part of the confidence
   policy, so it is auditable and switchable like the thresholds.
2. After classification, apply the floor: if the window carries a high-severity
   signal and the band is `BENIGN`, reclassify to `UNCERTAIN` and record the
   reason in the decision rationale and audit chain.
3. Leave `MALICIOUS` and containment semantics unchanged.
4. Emit a metric for "severity floor applied" so escalation growth is visible.

This keeps the Phase 1 claim ("conservative, bounded unsafe containment") and
removes the Phase 3 finding ("silently benign on real credential access") with
the smallest defensible change.

## Validation (required before this is called implemented)

- Unit: high-severity signal + low confidence → `UNCERTAIN`, never `BENIGN`,
  for every intel state including `absent`.
- Unit: high-severity signal + low confidence + benign asset → still
  `UNCERTAIN`; the floor is severity-based, not criticality-based.
- Property: applying the floor never lowers a classification band.
- Phase 1 catalog: unsafe containment must not increase; record any escalation
  change.
- Phase 3 external rerun: `neutral` missed-malicious should fall from 19 to 0
  attack windows, unsafe containment must stay 0, and the escalation count must
  be reported as the cost. The stream hash is unchanged; predictions change.
- Docs: update `docs/evaluation-external.md` and production-readiness with the
  new behaviour and its cost.

## Non-goals

- No threshold change and no fitting on OTRF data.
- No automatic containment without intel corroboration.
- No claim that B improves detection accuracy; it changes a failure mode from
  silent `BENIGN` to explicit escalation.

## Decision

**Option B adopted on 2026-12-06.** D remains a later increment once a benign
corpus with administrative LSASS-like activity exists. C is not adopted on the
current evidence.

Implementation: `high_severity_techniques` is part of
`ConfidencePolicy` (default list plus environment override
`CAIRA_HIGH_SEVERITY_TECHNIQUES`); `apply_severity_floor` is applied after
classification in both the deterministic evaluation pipeline and the
production integrated investigation path, and in the decision-preview engine.
The audit chain records `SEVERITY_FLOOR_APPLIED`, the decision rationale, and
the evaluator returns `severity_floor_count`.

Validation outcome:

- Unit and property tests pass, including benign-asset and every-intel-state
  cases, and the floor never lowers a band.
- Phase 1: unsafe containment unchanged at 0.0875; all other arm metrics
  unchanged.
- Phase 3 external: neutral silent-`BENIGN` attack windows fell from 19 to 0;
  unsafe containment stayed 0; escalations in the neutral arm rose from 8 to
  28 of 55. Blocklist behaviour was unchanged. Stream hashes are unchanged
  (`29cf79dc…`, `31c8b607…`).
- Detection is unchanged: malicious recall remains 0 and containment remains
  0 in both arms.

The detailed results are in `docs/evaluation-external.md`.
