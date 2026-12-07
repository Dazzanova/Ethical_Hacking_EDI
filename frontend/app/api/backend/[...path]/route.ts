import { NextRequest, NextResponse } from "next/server";
import {
  isSameOrigin,
  safeEqual,
  CSRF_COOKIE,
  SESSION_COOKIE,
  SessionRegistryError,
  signBackendAssertion,
  verifySession,
} from "@/lib/auth";

export const dynamic = "force-dynamic";

const SAFE_FORWARD_HEADERS = ["accept", "content-type", "if-none-match", "idempotency-key"] as const;
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

async function proxyRequest(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
) {
  const { path } = await context.params;
  if (!path.length || path.some((segment) => segment === "." || segment === "..")) {
    return NextResponse.json({ detail: "Invalid API path" }, { status: 400 });
  }

  const token = request.cookies.get(SESSION_COOKIE)?.value;
  if (!token) return NextResponse.json({ detail: "Sign in to access the incident API" }, { status: 401 });
  let session;
  try {
    session = await verifySession(token, request.cookies.get(CSRF_COOKIE)?.value || "");
  } catch (error) {
    const status = error instanceof SessionRegistryError && error.status !== 401 ? 503 : 401;
    return NextResponse.json({ detail: status === 503 ? "Session validation is unavailable" : "Session expired; sign in again" }, { status });
  }

  const method = request.method.toUpperCase();
  if (!SAFE_METHODS.has(method)) {
    if (!isSameOrigin(request)) return NextResponse.json({ detail: "Invalid request origin" }, { status: 403 });
    if (!safeEqual(request.headers.get("x-csrf-token") || undefined, session.csrf)) {
      return NextResponse.json({ detail: "CSRF validation failed" }, { status: 403 });
    }
  }

  const backend = (process.env.CAIRA_BACKEND_URL || "http://localhost:8000").replace(/\/$/, "");
  const target = new URL(`${backend}/api/${path.map(encodeURIComponent).join("/")}`);
  target.search = request.nextUrl.search;

  const headers = new Headers();
  for (const name of SAFE_FORWARD_HEADERS) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  // Caller-supplied identity, role, cookies, and API keys are never forwarded.
  try {
    headers.set("X-Operator-Assertion", signBackendAssertion(session, token));
  } catch {
    return NextResponse.json({ detail: "Trusted operator assertion is not configured" }, { status: 503 });
  }

  const body = method === "GET" || method === "HEAD" ? undefined : await request.arrayBuffer();
  let upstream: Response;
  try {
    upstream = await fetch(target, {
      method,
      headers,
      body,
      cache: "no-store",
      redirect: "manual",
      signal: AbortSignal.timeout(30_000),
    });
  } catch {
    return NextResponse.json({ detail: "Incident API is unavailable" }, { status: 502 });
  }

  const responseHeaders = new Headers();
  for (const name of ["content-type", "content-disposition", "cache-control"] as const) {
    const value = upstream.headers.get(name);
    if (value) responseHeaders.set(name, value);
  }
  responseHeaders.set("Cache-Control", "no-store");
  return new NextResponse(await upstream.arrayBuffer(), {
    status: upstream.status,
    headers: responseHeaders,
  });
}

export const GET = proxyRequest;
export const HEAD = proxyRequest;
export const POST = proxyRequest;
export const PUT = proxyRequest;
export const PATCH = proxyRequest;
export const DELETE = proxyRequest;
