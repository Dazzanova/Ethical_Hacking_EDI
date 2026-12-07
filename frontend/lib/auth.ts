import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { SignJWT, jwtVerify } from "jose";
import * as oidc from "openid-client";

export const SESSION_COOKIE = "caira_session";
export const CSRF_COOKIE = "caira_csrf";
export const TRANSACTION_COOKIE = "caira_oidc_transaction";
export const SESSION_TTL_SECONDS = 8 * 60 * 60;
const TRANSACTION_TTL_SECONDS = 5 * 60;
const ASSERTION_LIFETIME_SECONDS = 60;

export type OperatorSession = {
  sub: string;
  role: "analyst" | "tier2" | "admin";
  name: string;
  csrf: string;
  iss: string;
  exp: number;
  created_at?: string;
  last_activity_at?: string;
  idle_expires_at?: string;
};

function secretBytes(name: string): Uint8Array {
  const value = process.env[name] || "";
  if (Buffer.byteLength(value) < 32) throw new Error(`${name} must be at least 32 bytes`);
  return new TextEncoder().encode(value);
}

export function oidcIssuer(): string {
  const value = process.env.CAIRA_OIDC_ISSUER;
  if (!value) throw new Error("OIDC login is not configured");
  const issuer = new URL(value);
  if (issuer.protocol !== "https:" && process.env.NODE_ENV === "production") {
    throw new Error("Production OIDC issuer must use HTTPS");
  }
  return value.trim();
}

function oidcClientId(): string {
  const value = process.env.CAIRA_OIDC_CLIENT_ID;
  if (!value) throw new Error("CAIRA_OIDC_CLIENT_ID is required");
  return value;
}

function oidcClientSecret(): string {
  const value = process.env.CAIRA_OIDC_CLIENT_SECRET;
  if (!value) throw new Error("CAIRA_OIDC_CLIENT_SECRET is required");
  return value;
}

let configurationPromise: Promise<oidc.Configuration> | undefined;
export function oidcConfiguration(): Promise<oidc.Configuration> {
  if (!configurationPromise) {
    configurationPromise = oidc.discovery(
      new URL(oidcIssuer()),
      oidcClientId(),
      oidcClientSecret(),
    ).catch((error: unknown) => {
      configurationPromise = undefined;
      throw error;
    });
  }
  return configurationPromise;
}

export function callbackUrl(): string {
  const value = process.env.CAIRA_OIDC_REDIRECT_URI;
  if (!value) throw new Error("CAIRA_OIDC_REDIRECT_URI is required");
  return value;
}

export function mapOperatorRole(claims: Record<string, unknown>): "analyst" | "tier2" | "admin" {
  const claimName = process.env.CAIRA_OIDC_ROLE_CLAIM || "groups";
  const raw = claims[claimName];
  const values = Array.isArray(raw) ? raw : typeof raw === "string" ? [raw] : [];
  let mapping: Record<string, string>;
  try {
    mapping = JSON.parse(process.env.CAIRA_OIDC_ROLE_MAP || "{}");
  } catch {
    throw new Error("CAIRA_OIDC_ROLE_MAP must be valid JSON");
  }
  const roles = values.map((value) => mapping[String(value)]).filter(
    (role): role is "analyst" | "tier2" | "admin" =>
      role === "analyst" || role === "tier2" || role === "admin",
  );
  if (!roles.length) throw new Error("No trusted CAIRA role is mapped from the identity claims");
  const rank = { analyst: 1, tier2: 2, admin: 3 };
  return roles.reduce((best, role) => rank[role] > rank[best] ? role : best, "analyst");
}

export async function createTransactionCookie(state: string, nonce: string, verifier: string): Promise<string> {
  return new SignJWT({ state, nonce, verifier })
    .setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .setIssuer("caira-oidc-transaction")
    .setAudience(oidcIssuer())
    .setIssuedAt()
    .setExpirationTime(`${TRANSACTION_TTL_SECONDS}s`)
    .sign(secretBytes("CAIRA_SESSION_SECRET"));
}

export async function verifyTransactionCookie(token: string) {
  const { payload } = await jwtVerify(token, secretBytes("CAIRA_SESSION_SECRET"), {
    algorithms: ["HS256"],
    issuer: "caira-oidc-transaction",
    audience: oidcIssuer(),
  });
  if (typeof payload.state !== "string" || typeof payload.nonce !== "string" || typeof payload.verifier !== "string") {
    throw new Error("OIDC transaction is incomplete");
  }
  return { state: payload.state, nonce: payload.nonce, verifier: payload.verifier };
}

function backendUrl(): string {
  return (process.env.CAIRA_BACKEND_URL || "http://localhost:8000").replace(/\/$/, "");
}

export class SessionRegistryError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

async function sessionRegistry(path: string, payload: Record<string, unknown>) {
  const secret = process.env.CAIRA_SESSION_REGISTRY_SECRET || "";
  if (Buffer.byteLength(secret) < 32) throw new Error("CAIRA_SESSION_REGISTRY_SECRET must be at least 32 bytes");
  let response: Response;
  try {
    response = await fetch(`${backendUrl()}/internal/auth/${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Session-Registry-Key": secret },
      body: JSON.stringify(payload),
      cache: "no-store",
      signal: AbortSignal.timeout(5_000),
    });
  } catch {
    throw new SessionRegistryError("Session registry is unavailable", 503);
  }
  if (!response.ok) {
    const detail = await response.json().catch(() => ({})) as { detail?: string };
    throw new SessionRegistryError(detail.detail || `Session registry request failed (${response.status})`, response.status);
  }
  return response.json() as Promise<{ session?: Omit<OperatorSession, "csrf">; revoked?: boolean }>;
}

export async function createSessionCookie(input: {
  issuer: string;
  subject: string;
  role: "analyst" | "tier2" | "admin";
  name: string;
}): Promise<{ token: string; session: OperatorSession }> {
  const token = randomBytes(32).toString("base64url");
  const csrf = randomBytes(32).toString("base64url");
  const response = await sessionRegistry("sessions", {
    session_token: token,
    csrf_token: csrf,
    issuer: input.issuer,
    subject: input.subject,
    role: input.role,
    name: input.name,
  });
  if (!response.session) throw new Error("Session registry returned no session");
  return { token, session: { ...response.session, csrf } };
}

export async function verifySession(token: string, csrfToken: string): Promise<OperatorSession> {
  if (!token || !csrfToken) throw new Error("Session or CSRF cookie is missing");
  const response = await sessionRegistry("sessions/validate", {
    session_token: token,
    csrf_token: csrfToken,
  });
  if (!response.session) throw new Error("Session registry returned no active session");
  return { ...response.session, csrf: csrfToken };
}

export async function revokeSession(token: string, csrfToken: string): Promise<void> {
  if (!token) return;
  await sessionRegistry("sessions/revoke", {
    session_token: token,
    csrf_token: csrfToken,
    revoked_by: "operator-logout",
  });
}

export function signBackendAssertion(session: OperatorSession, sessionToken: string): string {
  const key = process.env.CAIRA_OPERATOR_ASSERTION_SECRET || "";
  if (Buffer.byteLength(key) < 32) throw new Error("CAIRA_OPERATOR_ASSERTION_SECRET must be at least 32 bytes");
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const claims = Buffer.from(JSON.stringify({
    iss: process.env.CAIRA_OPERATOR_ASSERTION_ISSUER || "caira-web-bff",
    aud: process.env.CAIRA_OPERATOR_ASSERTION_AUDIENCE || "caira-api",
    sub: session.sub,
    operator_id: session.sub,
    role: session.role,
    name: session.name,
    iat: now,
    exp: now + ASSERTION_LIFETIME_SECONDS,
    jti: randomBytes(24).toString("base64url"),
    sid: createHash("sha256").update(sessionToken).digest("hex"),
  })).toString("base64url");
  const input = `${header}.${claims}`;
  const signature = createHmac("sha256", key).update(input).digest("base64url");
  return `${input}.${signature}`;
}

export function safeEqual(left: string | undefined, right: string): boolean {
  if (!left) return false;
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}

export function isSameOrigin(request: Request): boolean {
  const origin = request.headers.get("origin");
  return !!origin && origin === new URL(request.url).origin;
}

export function randomCsrfFallback(): string {
  return randomBytes(32).toString("base64url");
}
