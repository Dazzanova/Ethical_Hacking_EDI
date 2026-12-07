import { timingSafeEqual } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";

export const dynamic = "force-dynamic";

const SAFE_FORWARD_HEADERS = ["accept", "content-type", "if-none-match"] as const;

function sessionMatches(candidate: string | undefined, expected: string): boolean {
  if (!candidate) return false;
  const candidateBytes = Buffer.from(candidate);
  const expectedBytes = Buffer.from(expected);
  return candidateBytes.length === expectedBytes.length && timingSafeEqual(candidateBytes, expectedBytes);
}

async function proxyRequest(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> },
) {
  const { path } = await context.params;
  if (!path.length || path.some((segment) => segment === "." || segment === "..")) {
    return NextResponse.json({ detail: "Invalid API path" }, { status: 400 });
  }
  const uiToken = process.env.CAIRA_UI_ACCESS_TOKEN;
  if (process.env.NODE_ENV === "production" && !uiToken) {
    return NextResponse.json({ detail: "CAIRA_UI_ACCESS_TOKEN must be configured" }, { status: 503 });
  }
  if (uiToken && !sessionMatches(request.cookies.get("caira_session")?.value, uiToken)) {
    return NextResponse.json({ detail: "Sign in to access the incident API" }, { status: 401 });
  }
  const backend = (process.env.CAIRA_BACKEND_URL || "http://localhost:8000").replace(/\/$/, "");
  const target = new URL(`${backend}/api/${path.map(encodeURIComponent).join("/")}`);
  target.search = request.nextUrl.search;

  const headers = new Headers();
  for (const name of SAFE_FORWARD_HEADERS) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }

  // These values are supplied only by the server. In production, the backend
  // derives the role from this credential and ignores the role header.
  const apiKey = process.env.CAIRA_FRONTEND_API_KEY || process.env.CAIRA_API_KEY;
  if (apiKey) headers.set("X-API-Key", apiKey);
  headers.set("X-Role", process.env.CAIRA_FRONTEND_ROLE || "analyst");

  const method = request.method.toUpperCase();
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
