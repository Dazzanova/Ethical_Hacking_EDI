# Containment Candidates

Containment candidates are the explicit human-approval path for endpoint
telemetry that carries a reviewed high-severity technique but does not reach the
`MALICIOUS` confidence band. They exist so a serious signal is never silently
labelled benign and never auto-contained.

## Why this exists

The severity floor upgrades a `BENIGN` decision to `UNCERTAIN` when a high
severity technique is present, but the containment recommendation remains
intel-gated: `ISOLATE_HOST` normally requires `MALICIOUS` confidence of at
least `0.75`. That leaves a real gap. A host can show credential-dumping
behaviour without the corroborating threat-intel signal needed for a
`MALICIOUS`-band containment recommendation.

A candidate closes that gap without weakening the deterministic policy:

- the deterministic policy still never contains on `UNCERTAIN`;
- an individually authenticated tier-2 or admin operator may approve isolation;
- the initiator ID is captured from the durable investigation job and cannot approve their own candidate;
- the approval is an explicit, audited override of the malicious threshold;
- simulation remains the default, and real execution additionally requires an
  admin approver/executor and `CAIRA_ALLOW_REAL_ACTIONS=true`.

## Eligibility

A candidate is created when both conditions hold after an investigation is
persisted:

1. the final classification is `UNCERTAIN` (including a floor upgrade); and
2. the alert payload contains a reviewed high-severity technique from the
   versioned policy set (`CAIRA_HIGH_SEVERITY_TECHNIQUES` can extend it).

`MALICIOUS` decisions follow the normal containment path. `BENIGN` decisions
never become candidates. Creation is idempotent per alert.

Candidates created by the evaluation harness are marked `is_evaluation=true`
and carry the evaluation run id. They are excluded from the operational queue
by default and cannot be approved through the normal queue workflow.

## Lifecycle

| State | Meaning |
| --- | --- |
| `PENDING` | Waiting for a tier-2 or admin decision. |
| `APPROVED` | A named approver authorised isolation; the action was simulated or executed. |
| `REJECTED` | A named approver declined; nothing was executed. |

A resolved candidate is retained as history. Only `PENDING` candidates can be
approved or rejected. Repeating an approval returns the original execution.

## API

| Method | Path | Permission |
| --- | --- | --- |
| `GET` | `/api/containment-candidates?status=PENDING&include_evaluation=false` | `candidate:list` |
| `POST` | `/api/containment-candidates/{candidate_id}/approve` | `candidate:approve` |
| `POST` | `/api/containment-candidates/{candidate_id}/reject` | `candidate:reject` |

`candidate:list` is available to analysts, tier-2, and admin. Approval and
rejection are limited to tier-2 and admin.

The approve and reject bodies accept an optional `note`; approval also accepts
an optional `idempotency_key`, which defaults to
`candidate:<candidate_id>:action`.

## Audit events

- `CONTAINMENT_CANDIDATE_CREATED`
- `CONTAINMENT_CANDIDATE_APPROVED`
- `CONTAINMENT_CANDIDATE_REJECTED`

Approval events record the stable initiator and approver IDs, authenticated role, exact target, technique evidence, confidence, blast radius, execution ID, action status/mode, and overridden threshold. Candidate creation and resolution are appended to the same hash-chained audit log as every other decision. Candidates without a known initiator (such as legacy rows) fail closed for approval.

## UI

The incidents page shows a **Containment Candidates** panel above the incident
list. Each row shows the alert, asset, user, confidence, asset criticality, and
techniques, with Approve and Reject controls. Approval reports whether the
action was simulated or executed.

## Safety invariants

- No candidate is contained automatically; a human must approve it.
- The generic action API is unchanged and still rejects `ISOLATE_HOST` below
  `0.75`.
- Evaluations never enter the operational queue.
- Approval without an individually authenticated operator is rejected.
- An initiator cannot approve their own candidate.
- Rejection never creates an `ActionExecution`.
- `BLOCK_IP` on assets with criticality `>= 0.8` requires approval; the generic action API rejects self-approval.

## Tests

`backend/tests/test_phase15_containment_candidates.py` covers eligibility,
idempotent creation, evaluation isolation, the audited override, approval and
rejection, retry idempotency, permission enforcement, and real-vs-simulated
selection.

## Limitations

- Eligibility currently depends on the reviewed technique set, not on a learned
  model of endpoint severity.
- Candidate approval changes no external system during evaluation, so the
  workflow's operational benefit is argued from policy and audit semantics, not
  measured in a live environment.
- There is no SLA or automatic expiry for pending candidates yet.
