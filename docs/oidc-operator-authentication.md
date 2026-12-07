# Individual Operator Authentication

CAIRA uses the Next.js application as a same-origin backend-for-frontend (BFF). OIDC credentials and provider tokens remain in the server runtime; the browser only receives a short-lived, `HttpOnly` session cookie.

## Request trust path

1. `GET /api/auth/login` discovers the configured issuer and starts OIDC Authorization Code Flow with PKCE (`S256`), random `state`, `nonce`, and a one-time verifier held in a signed, short-lived, `HttpOnly` transaction cookie.
2. `GET /api/auth/callback` uses `openid-client` to exchange the code and validate the response, ID-token signature/JWKS, issuer, audience, state, nonce, and expiry. CAIRA maps a trusted claim through the explicit role map; an unmapped identity is rejected.
3. CAIRA creates a cryptographically random opaque session cookie (256 bits). The backend stores only its SHA-256 digest in PostgreSQL/SQLite, alongside issuer, stable `issuer|sub`, role, timestamps, CSRF digest, and revocation state. Sessions have an eight-hour absolute lifetime and a 15-minute rolling idle lifetime by default. No provider access/refresh/ID tokens are persisted or returned.
4. The BFF validates the opaque cookie and CSRF cookie against the database-backed registry on every proxied request. State-changing requests also require a same-origin `Origin` and matching `X-CSRF-Token`. The BFF strips caller-supplied identity, role, API-key, and cookie headers and mints a one-minute HS256 operator assertion with a unique `jti`.
5. FastAPI verifies the assertion signature, issuer, audience, lifetime, subject, allowlisted role, and session-digest binding. In the same PostgreSQL transaction it locks and rechecks the current active operator/session role and consumes the assertion `jti`; replay or revocation races fail closed. `get_actor()` reads only the actor attached by authentication middleware. `X-Actor` and `X-Role` are never identity sources.

The assertion signing secret must be shared by the frontend BFF and backend, held only in server-side runtime environment, and at least 32 bytes. The session-registry secret must also be shared by the BFF and backend, be at least 32 bytes, and differ from the assertion and transaction-cookie secrets. The assertion issuer/audience values must match on both services.

## Role mapping

Configure the provider's stable issuer, client, and exact redirect URL. The configured role claim can be a string or string array; each allowed claim value must be explicitly mapped to `analyst`, `tier2`, or `admin`. If multiple mapped claims are present, the highest mapped role wins. Unknown or unmapped claims fail closed.

Example:

```dotenv
CAIRA_OIDC_ROLE_CLAIM=groups
CAIRA_OIDC_ROLE_MAP={"caira-analysts":"analyst","caira-tier2":"tier2","caira-admins":"admin"}
```

Do not map broad organization-wide groups to `admin`. Do not put `CAIRA_OIDC_CLIENT_SECRET`, `CAIRA_SESSION_SECRET`, or `CAIRA_OPERATOR_ASSERTION_SECRET` in a `NEXT_PUBLIC_*` variable or build argument.

## Deployment

Copy `frontend/.env.example` values into the root Compose `.env` or the frontend runtime environment. Set the same assertion secret, session-registry secret, and assertion issuer/audience on the backend and frontend; set `CAIRA_TRUSTED_OIDC_ISSUER` on the backend to the configured OIDC issuer. In Compose, OIDC provider credentials and secrets are runtime environment variables, never image build args. Production requires PostgreSQL, Alembic migrations, HTTPS issuer and redirect URLs, and valid assertion/registry secrets when OIDC is enabled.

For a local OIDC provider, configure its client for:

- Redirect URI: `http://localhost:3000/api/auth/callback`
- Response type: `code`
- PKCE: `S256`
- Scopes: `openid profile email` (plus any provider-required group/role scopes)
- Role claim: the exact configured `CAIRA_OIDC_ROLE_CLAIM`

Run the frontend with `npm run dev`; the app redirects to the provider from its sign-in page. `npm run test` exercises session signing, expiry, role mapping, backend assertions, logout, and CSRF checks. `npm run test:oidc-live` performs a real discovery/client-configuration check against the configured issuer; it does not complete interactive user authentication. Complete one browser login in each environment to verify provider-specific MFA, consent, group claims, and redirect configuration.

## Run locally and with Docker

1. Create the frontend runtime environment from the template and fill it with the values registered in the chosen OIDC provider:

   ```bash
   cp frontend/.env.example frontend/.env.local
   # Set OIDC issuer/client/role claims, CAIRA_SESSION_REGISTRY_SECRET,
   # CAIRA_SESSION_SECRET and CAIRA_OPERATOR_ASSERTION_SECRET (all distinct).
   # Use the same CAIRA_SESSION_REGISTRY_SECRET value for the backend process.
   ```

2. Install backend dependencies and run locally with SQLite:

   ```bash
   cd backend
   python3 -m venv .venv
   . .venv/bin/activate
   pip install -r requirements.txt
   CAIRA_ENV=development DATABASE_URL=sqlite:///./caira.db CAIRA_AUTO_CREATE_SCHEMA=true CAIRA_SESSION_REGISTRY_SECRET='replace-with-a-random-32-byte-plus-secret' CAIRA_TRUSTED_OIDC_ISSUER='https://your-idp.example' uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
   ```

3. In another terminal, run the frontend:

   ```bash
   cd frontend
   npm ci
   npm run dev
   ```

   Browse to `http://localhost:3000`; sign in through the configured identity provider. The local redirect URI is `http://localhost:3000/api/auth/callback`.

For the full PostgreSQL stack, create the root Compose `.env` with the frontend settings above plus `CAIRA_SESSION_REGISTRY_SECRET`, `CAIRA_OPERATOR_ASSERTION_SECRET`, `CAIRA_OPERATOR_ASSERTION_ISSUER`, and `CAIRA_OPERATOR_ASSERTION_AUDIENCE` (the registry and assertion secrets must each match between frontend and backend, but must differ from one another), then run:

```bash
docker compose up --build
```

Compose starts PostgreSQL, applies Alembic migrations in the backend image, starts the investigation worker, and serves the frontend on port 3000. For migrations only, activate the backend virtual environment and use `DATABASE_URL=postgresql+psycopg://... alembic upgrade head` from `backend/`.

## API and workers

- Human browser requests reach FastAPI only through the BFF operator assertion.
- Direct service-to-service clients may use `CAIRA_ROLE_KEYS` (`role=key`) for non-human service identities. Such actors are identified as `service:<role>` and cannot approve containment candidates.
- With no production credentials configured, startup fails closed. In local development with no credentials, the backend's legacy convenience identity is fixed at analyst and caller identity headers are ignored.
- The worker uses its existing database access and does not impersonate the initiating operator. The investigation job stores the stable initiator ID, role, and identity type; investigation audit entries preserve that initiator separately from any later approver or action executor.
- Administrators can immediately revoke all sessions for an operator with `POST /api/admin/operators/sessions/revoke` and `{ "operator_id": "issuer|subject" }`. `POST /api/admin/operators/authorization` accepts `role` and/or `active`; role changes and deprovisioning revoke existing sessions. Deprovisioned accounts cannot create new sessions until an admin reactivates them. These endpoints require an individual admin session and are audited.
- API assertions carry only the SHA-256 session digest, never the opaque cookie. FastAPI checks that digest against the active DB session and current operator role before consuming the unique JTI; API-key/service actors remain on their existing authentication path.
- A trusted role claim change observed at the next OIDC login updates the operator role and revokes all older sessions. For immediate handling of IdP group removal or account disablement, invoke the admin authorization/deprovisioning endpoint from the organization’s identity lifecycle process.

## Approval and audit

Containment candidate approval requires an individually authenticated tier-2/admin operator. The candidate's initiator is captured from the queued job; the same stable operator ID cannot approve it. Candidates without a stored initiator (for example, old pre-migration rows) fail closed for approval. Approval audit content includes initiator, authenticated approver and role, target, techniques/evidence, confidence, blast radius, and execution identity. Simulation remains the default. Real actions still require an admin approver/executor and `CAIRA_ALLOW_REAL_ACTIONS=true`.

Critical-asset `BLOCK_IP` now requires approval at criticality `>= 0.8`; high-impact approvals submitted by the same operator who initiated the action are denied. The generic action endpoint does not accept a caller-chosen approver identity. A full pending approval-request workflow for arbitrary generic actions is not implemented; high-impact candidate actions use the established independently approved candidate workflow.

## Limitations and operations

- Provider role/group changes are not polled continuously and no IdP lifecycle webhook is built in. A newly observed role at login invalidates old sessions; for immediate provider-side deprovisioning, connect the organization’s IdP lifecycle event to the documented admin API. CAIRA-side revocation is immediate and database-backed.
- RP-initiated provider logout is used when discovery advertises `end_session_endpoint`; local revocation completes first and is not rolled back if the provider is unavailable. Providers requiring an `id_token_hint` may ignore this logout redirect because provider tokens are intentionally not retained.
- OIDC group overage or provider-specific claim transformations must be configured to expose the mapped claim in the ID token. Missing claims deny login.
- Use TLS end-to-end or terminate it at a trusted reverse proxy, protect the BFF/backend network, rotate secrets, and do not expose assertion/registry secrets or raw session/CSRF values in logs or support bundles. Session validation and assertion acceptance fail closed when the registry database is unavailable. Logout reports a revocation error if persistence is unavailable; clearing the browser cookie alone cannot revoke a previously copied cookie.
