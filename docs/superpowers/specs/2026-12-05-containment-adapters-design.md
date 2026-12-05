# Containment Adapter Layer — Design

Date: 2026-12-05
Status: approved

## Goal

Turn CAIRA's gated `execute` path from a recorded stub into a real, auditable
containment integration without coupling the core to a specific vendor.

## Scope

- Adapter protocol with a `dry_run` default and a signed generic webhook.
- Adapter selection via `CAIRA_ACTION_ADAPTER`.
- `ActionExecution` records adapter name, target, external reference, and error.
- Existing gates remain: role permission, confidence, approval, and
  `CAIRA_ALLOW_REAL_ACTIONS`.
- Adapter failures are recorded and returned; they never crash the request.

## Out of scope

- Vendor EDR/firewall SDKs.
- Automatic retries that could repeat a side effect.
- Real actions during evaluation or simulation.

## Architecture

```
router (admin, allow flag)
  -> action_policy.execute_action
       -> confidence/approval gate
       -> idempotency lookup
       -> record PENDING
       -> adapter = registry.get_adapter()
       -> adapter.execute(context)
       -> record EXECUTED / DRY_RUN / FAILED
```

### Adapter contract

`execute(context: ActionContext) -> AdapterResult`

- `ActionContext`: execution id, idempotency key, alert id, action, target,
  confidence, approved_by.
- `AdapterResult`: `ok`, `reference`, `detail`, `status_code`.

### Webhook contract

- POST JSON to `CAIRA_WEBHOOK_URL`.
- `X-CAIRA-Signature: sha256=<hex HMAC-SHA256(secret, body)>`.
- Requires `CAIRA_WEBHOOK_SECRET`, HTTPS outside localhost.
- Bounded timeout, capped response read, retry only on 5xx/connection errors.

## Data model

`action_executions` adds `target`, `adapter`, `adapter_reference`, `error`.

## Safety invariants

1. `execute` still requires `CAIRA_ALLOW_REAL_ACTIONS=true`.
2. Dry-run is the default adapter.
3. Idempotency keys prevent duplicate adapter calls.
4. Adapter output is never treated as a new instruction.
5. Secret values are never written to records or logs.
