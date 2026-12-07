import { NextRequest, NextResponse } from "next/server";
import * as oidc from "openid-client";
import {
  callbackUrl,
  CSRF_COOKIE,
  isSameOrigin,
  oidcConfiguration,
  revokeSession,
  safeEqual,
  SESSION_COOKIE,
  verifySession,
} from "@/lib/auth";

export const dynamic = "force-dynamic";

function clearCookies(response: NextResponse) {
  response.cookies.set(SESSION_COOKIE, "", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: 0,
  });
  response.cookies.set(CSRF_COOKIE, "", {
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: 0,
  });
}

async function providerLogoutUrl(): Promise<string | null> {
  try {
    const config = await oidcConfiguration();
    if (!config.serverMetadata().end_session_endpoint) return null;
    const postLogout = new URL("/", callbackUrl()).toString();
    return oidc.buildEndSessionUrl(config, {
      client_id: process.env.CAIRA_OIDC_CLIENT_ID || "",
      post_logout_redirect_uri: postLogout,
    }).toString();
  } catch {
    // Local session revocation has already completed. Provider availability is optional.
    return null;
  }
}

export async function POST(request: NextRequest) {
  if (!isSameOrigin(request)) return NextResponse.json({ detail: "Invalid request origin" }, { status: 403 });

  const token = request.cookies.get(SESSION_COOKIE)?.value || "";
  const csrfCookie = request.cookies.get(CSRF_COOKIE)?.value || "";
  if (token && (!csrfCookie || !safeEqual(request.headers.get("x-csrf-token") || undefined, csrfCookie))) {
    return NextResponse.json({ detail: "CSRF validation failed" }, { status: 403 });
  }
  if (token) {
    try {
      const session = await verifySession(token, csrfCookie);
      if (!safeEqual(request.headers.get("x-csrf-token") || undefined, session.csrf)) {
        return NextResponse.json({ detail: "CSRF validation failed" }, { status: 403 });
      }
    } catch {
      // Expired/revoked sessions can still be cleared; same-origin is still required.
    }
    try {
      await revokeSession(token, csrfCookie);
    } catch {
      const response = NextResponse.json({ detail: "Session revocation is temporarily unavailable" }, { status: 503 });
      clearCookies(response);
      return response;
    }
  }

  const logoutUrl = await providerLogoutUrl();
  const response = NextResponse.json({ authenticated: false, logoutUrl });
  response.headers.set("Cache-Control", "no-store");
  clearCookies(response);
  return response;
}
