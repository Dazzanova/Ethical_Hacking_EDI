import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { afterEach, beforeEach, test } from "node:test";
import { NextRequest } from "next/server";
import { POST as logout } from "../app/api/auth/logout/route";
import { GET as sessionStatus } from "../app/api/session/route";
import {
  createSessionCookie,
  createTransactionCookie,
  mapOperatorRole,
  safeEqual,
  signBackendAssertion,
  verifySession,
  verifyTransactionCookie,
} from "../lib/auth";

const savedFetch = globalThis.fetch;
const originalEnv = {
  session: process.env.CAIRA_SESSION_SECRET,
  assertion: process.env.CAIRA_OPERATOR_ASSERTION_SECRET,
  registry: process.env.CAIRA_SESSION_REGISTRY_SECRET,
  backend: process.env.CAIRA_BACKEND_URL,
  issuer: process.env.CAIRA_OIDC_ISSUER,
  roleClaim: process.env.CAIRA_OIDC_ROLE_CLAIM,
  roleMap: process.env.CAIRA_OIDC_ROLE_MAP,
};
let registryCalls: Array<{ path: string; payload: Record<string, unknown> }> = [];
let validationStatus = 200;

const storedSession = {
  sub: "https://identity.example.test|stable-subject",
  role: "tier2" as const,
  name: "Operator Example",
  iss: "https://identity.example.test",
  exp: Math.floor(Date.now() / 1000) + 8 * 60 * 60,
  created_at: new Date().toISOString(),
  last_activity_at: new Date().toISOString(),
  idle_expires_at: new Date(Date.now() + 15 * 60_000).toISOString(),
};

function installRegistryMock() {
  registryCalls = [];
  validationStatus = 200;
  globalThis.fetch = async (input, init) => {
    const url = String(input);
    const path = url.split("/internal/auth/")[1] || "";
    const payload = JSON.parse(String(init?.body || "{}")) as Record<string, unknown>;
    registryCalls.push({ path, payload });
    if (path === "sessions/validate" && validationStatus !== 200) {
      return new Response(JSON.stringify({ detail: "Session invalid or expired" }), { status: validationStatus });
    }
    if (path === "sessions/revoke") return new Response(JSON.stringify({ revoked: true }), { status: 200 });
    if (path === "sessions") {
      return new Response(JSON.stringify({ session: {
        ...storedSession,
        sub: `${String(payload.issuer)}|${String(payload.subject)}`,
        role: payload.role,
        name: payload.name,
        iss: payload.issuer,
      } }), { status: 200 });
    }
    return new Response(JSON.stringify({ session: storedSession }), { status: 200 });
  };
}

beforeEach(() => {
  process.env.CAIRA_SESSION_SECRET = "test-session-secret-is-long-enough-32-bytes";
  process.env.CAIRA_OPERATOR_ASSERTION_SECRET = "test-operator-assertion-secret-is-at-least-32-bytes";
  process.env.CAIRA_SESSION_REGISTRY_SECRET = "test-session-registry-secret-is-at-least-32-bytes";
  process.env.CAIRA_BACKEND_URL = "http://backend.test";
  process.env.CAIRA_OIDC_ISSUER = "https://identity.example.test";
  process.env.CAIRA_OIDC_ROLE_CLAIM = "groups";
  process.env.CAIRA_OIDC_ROLE_MAP = JSON.stringify({ "caira-analysts": "analyst", "caira-tier2": "tier2", "caira-admins": "admin" });
  installRegistryMock();
});

afterEach(() => {
  globalThis.fetch = savedFetch;
  const entries = [
    ["CAIRA_SESSION_SECRET", originalEnv.session],
    ["CAIRA_OPERATOR_ASSERTION_SECRET", originalEnv.assertion],
    ["CAIRA_SESSION_REGISTRY_SECRET", originalEnv.registry],
    ["CAIRA_BACKEND_URL", originalEnv.backend],
    ["CAIRA_OIDC_ISSUER", originalEnv.issuer],
    ["CAIRA_OIDC_ROLE_CLAIM", originalEnv.roleClaim],
    ["CAIRA_OIDC_ROLE_MAP", originalEnv.roleMap],
  ] as const;
  for (const [key, value] of entries) {
    if (value === undefined) delete process.env[key]; else process.env[key] = value;
  }
});

test("maps only explicit trusted role claims and rejects unmapped identities", () => {
  assert.equal(mapOperatorRole({ groups: ["caira-analysts", "caira-tier2"] }), "tier2");
  assert.equal(mapOperatorRole({ groups: ["caira-admins"] }), "admin");
  assert.throws(() => mapOperatorRole({ groups: ["untrusted-admin"] }), /No trusted CAIRA role/);
});

test("creates cryptographically opaque session cookies and validates against the registry", async () => {
  const { token, session } = await createSessionCookie({
    issuer: "https://identity.example.test", subject: "00u-stable-subject", role: "tier2", name: "Operator Example",
  });
  assert.match(token, /^[A-Za-z0-9_-]{40,}$/);
  assert.equal(token.includes("."), false);
  assert.equal(session.sub, "https://identity.example.test|00u-stable-subject");
  assert.equal(registryCalls[0].path, "sessions");
  assert.equal(registryCalls[0].payload.session_token, token);
  const checked = await verifySession(token, session.csrf);
  assert.equal(checked.role, "tier2");
  assert.equal(registryCalls[1].path, "sessions/validate");
  assert.equal(registryCalls[1].payload.csrf_token, session.csrf);
});

test("OIDC transaction cookie is signed, short-lived and validates contents", async () => {
  const token = await createTransactionCookie("state-value", "nonce-value", "pkce-verifier");
  assert.deepEqual(await verifyTransactionCookie(token), {
    state: "state-value", nonce: "nonce-value", verifier: "pkce-verifier",
  });
  await assert.rejects(verifyTransactionCookie(`${token.slice(0, -1)}x`));
});

test("backend assertions are short-lived, audience-bound and use a fresh replay ID", () => {
  const session = {
    sub: "https://identity.example.test|stable", role: "admin" as const,
    name: "Ops", csrf: "csrf-value", iss: "https://identity.example.test", exp: storedSession.exp,
  };
  const sessionToken = "opaque-session-token-for-assertion-binding";
  const first = signBackendAssertion(session, sessionToken);
  const second = signBackendAssertion(session, sessionToken);
  const payload = JSON.parse(Buffer.from(first.split(".")[1], "base64url").toString());
  const secondPayload = JSON.parse(Buffer.from(second.split(".")[1], "base64url").toString());
  assert.equal(payload.sub, session.sub);
  assert.equal(payload.operator_id, session.sub);
  assert.equal(payload.role, "admin");
  assert.equal(payload.aud, "caira-api");
  assert.equal(payload.sid, createHash("sha256").update(sessionToken).digest("hex"));
  assert.equal(payload.exp - payload.iat, 60);
  assert.ok(payload.jti);
  assert.notEqual(payload.jti, secondPayload.jti);
  assert.equal(safeEqual(session.csrf, session.csrf), true);
  assert.equal(safeEqual("forged", session.csrf), false);
});

test("session endpoint rejects revoked or expired registry sessions", async () => {
  validationStatus = 401;
  const request = new NextRequest("http://localhost/api/session", {
    headers: { cookie: "caira_session=opaque-session;caira_csrf=csrf-cookie" },
  });
  const response = await sessionStatus(request);
  assert.equal(response.status, 401);
  assert.match(response.headers.get("set-cookie") || "", /caira_session=;/);
});

test("logout preserves origin/CSRF protection and calls server-side revocation", async () => {
  const { token, session } = await createSessionCookie({
    issuer: "https://identity.example.test", subject: "stable", role: "analyst", name: "Ops",
  });
  const cookie = `caira_session=${token}; caira_csrf=${session.csrf}`;
  const forgedOrigin = await logout(new NextRequest("http://localhost/api/auth/logout", {
    method: "POST", headers: { origin: "https://evil.example", cookie, "x-csrf-token": session.csrf },
  }));
  assert.equal(forgedOrigin.status, 403);

  const missingCsrf = await logout(new NextRequest("http://localhost/api/auth/logout", {
    method: "POST", headers: { origin: "http://localhost", cookie: `caira_session=${token}` },
  }));
  assert.equal(missingCsrf.status, 403);

  const valid = await logout(new NextRequest("http://localhost/api/auth/logout", {
    method: "POST", headers: { origin: "http://localhost", cookie, "x-csrf-token": session.csrf },
  }));
  assert.equal(valid.status, 200);
  assert.match(valid.headers.get("set-cookie") || "", /caira_session=;/);
  const revoke = registryCalls.find((call) => call.path === "sessions/revoke");
  assert.equal(revoke?.payload.session_token, token);
  assert.equal(revoke?.payload.csrf_token, session.csrf);
});
