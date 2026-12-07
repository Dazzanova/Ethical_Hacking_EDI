import { timingSafeEqual } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";

const COOKIE_NAME = "caira_session";
const COOKIE_MAX_AGE_SECONDS = 8 * 60 * 60;

function tokenMatches(candidate: string | undefined, expected: string): boolean {
  if (!candidate) return false;
  const candidateBytes = Buffer.from(candidate);
  const expectedBytes = Buffer.from(expected);
  return candidateBytes.length === expectedBytes.length && timingSafeEqual(candidateBytes, expectedBytes);
}

function configurationError() {
  if (process.env.NODE_ENV === "production" && !process.env.CAIRA_UI_ACCESS_TOKEN) {
    return NextResponse.json({ detail: "CAIRA_UI_ACCESS_TOKEN must be configured" }, { status: 503 });
  }
  return null;
}

export async function GET(request: NextRequest) {
  const configuration = configurationError();
  if (configuration) return configuration;
  const expected = process.env.CAIRA_UI_ACCESS_TOKEN;
  if (!expected) return NextResponse.json({ authenticated: true });
  const authenticated = tokenMatches(request.cookies.get(COOKIE_NAME)?.value, expected);
  return NextResponse.json({ authenticated }, { status: authenticated ? 200 : 401 });
}

export async function POST(request: NextRequest) {
  const configuration = configurationError();
  if (configuration) return configuration;
  const expected = process.env.CAIRA_UI_ACCESS_TOKEN;
  if (!expected) return NextResponse.json({ detail: "UI authentication is not configured" }, { status: 503 });

  let token: unknown;
  try {
    token = (await request.json()).token;
  } catch {
    return NextResponse.json({ detail: "A valid session token is required" }, { status: 400 });
  }
  if (typeof token !== "string" || !tokenMatches(token, expected)) {
    return NextResponse.json({ detail: "Invalid session token" }, { status: 401 });
  }

  const response = NextResponse.json({ authenticated: true });
  response.cookies.set(COOKIE_NAME, expected, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/api",
    maxAge: COOKIE_MAX_AGE_SECONDS,
  });
  return response;
}

export async function DELETE() {
  const response = NextResponse.json({ authenticated: false });
  response.cookies.set(COOKIE_NAME, "", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/api",
    maxAge: 0,
  });
  return response;
}
