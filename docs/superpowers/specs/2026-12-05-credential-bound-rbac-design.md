# Credential-Bound RBAC — Design

Date: 2026-12-05
Status: approved

## Problem

Roles are currently read from the `X-Role` header. Any caller who can reach a
mutating endpoint can assert `X-Role: admin` and pass the authorization gate.
The shared `CAIRA_API_KEY` proves possession of one secret, not an identity or
role. This is the largest remaining gap for a system whose thesis is safe,
gated containment.

## Scope

- Map API keys to roles through `CAIRA_ROLE_KEYS`.
- Resolve the actor's role from the presented key when role keys are configured.
- Ignore `X-Role` whenever a key-derived role exists.
- Keep the current shared-key + header behaviour for local development and
  existing tests when `CAIRA_ROLE_KEYS` is unset.
- Warn in production when role keys are absent.
- Make the root safety banner reflect whether real actions are enabled.

## Configuration

```
CAIRA_ROLE_KEYS="admin=<key>,tier2=<key>,analyst=<key>"
```

- Comma-separated `role=key` entries.
- Unknown roles and empty keys are ignored.
- Keys are compared in constant time.
- Role keys take precedence over `CAIRA_API_KEY` for mutating requests.
- Keys are never logged, returned, or stored in the database.

## Flow

```
mutating request
  -> role keys configured?
       yes: X-API-Key must match a role key -> request.state.role = role
            mismatch/missing -> 401
       no:  CAIRA_API_KEY check as today; X-Role remains the dev fallback
  -> get_actor reads request.state.role; if present, X-Role is ignored
  -> existing permission checks are unchanged
```

## Threat model

| Threat | Mitigation |
| --- | --- |
| Analyst claims admin via `X-Role` | Role comes from the key; header ignored |
| Stolen analyst key attempts execution | Key maps only to analyst permissions |
| Key leaked in logs or responses | Never logged or returned; constant-time compare |
| Misconfigured production auth | Startup warning when role keys are missing |

## Out of scope

- OIDC/JWT user login and browser session management.
- Per-user keys, rotation, or revocation APIs.
- Frontend distribution of role keys; a browser deployment should use a
  backend-for-frontend or OIDC rather than embedding service keys.

## Data model

No schema change.

## Tests

- Admin key can execute while `X-Role: analyst` is ignored.
- Analyst key sending `X-Role: admin` is denied.
- Invalid key is rejected on mutations and does not authenticate reads.
- Unset role keys preserve legacy `X-Role` behaviour.
- The actor name defaults to the bound role and never contains the key.
