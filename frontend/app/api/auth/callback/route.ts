import { NextRequest, NextResponse } from "next/server";
import * as oidc from "openid-client";
import {
  callbackUrl,
  createSessionCookie,
  mapOperatorRole,
  oidcConfiguration,
  oidcIssuer,
  CSRF_COOKIE,
  SESSION_COOKIE,
  TRANSACTION_COOKIE,
  verifyTransactionCookie,
} from "@/lib/auth";

export const dynamic = "force-dynamic";

function clearTransaction(response: NextResponse) {
  response.cookies.set(TRANSACTION_COOKIE, "", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/api/auth/callback",
    maxAge: 0,
  });
}

export async function GET(request: NextRequest) {
  const transaction = request.cookies.get(TRANSACTION_COOKIE)?.value;
  if (!transaction) return NextResponse.redirect(new URL("/?auth_error=login", request.url));
  try {
    const expected = await verifyTransactionCookie(transaction);
    const config = await oidcConfiguration();
    const tokens = await oidc.authorizationCodeGrant(
      config,
      new URL(request.url),
      {
        expectedState: expected.state,
        expectedNonce: expected.nonce,
        pkceCodeVerifier: expected.verifier,
      },
      { redirect_uri: callbackUrl() },
    );
    const claims = tokens.claims();
    if (!claims || typeof claims.sub !== "string" || !claims.sub) {
      throw new Error("Validated ID token did not contain a subject");
    }
    // openid-client validates the ID token signature, issuer, audience, expiry,
    // and nonce as part of authorizationCodeGrant before claims are returned.
    const role = mapOperatorRole(claims as Record<string, unknown>);
    const displayName = claims.name || claims.preferred_username || claims.email || claims.sub;
    const session = await createSessionCookie({
      issuer: oidcIssuer(),
      subject: claims.sub,
      role,
      name: String(displayName),
    });
    const response = NextResponse.redirect(new URL("/", request.url));
    const maxAge = Math.max(0, session.session.exp - Math.floor(Date.now() / 1000));
    response.cookies.set(SESSION_COOKIE, session.token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/",
      maxAge,
    });
    response.cookies.set(CSRF_COOKIE, session.session.csrf, {
      httpOnly: false,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/",
      maxAge,
    });
    clearTransaction(response);
    return response;
  } catch (error) {
    console.warn("OIDC callback rejected", error instanceof Error ? error.message : "unknown error");
    const response = NextResponse.redirect(new URL("/?auth_error=login", request.url));
    clearTransaction(response);
    response.cookies.set(SESSION_COOKIE, "", { httpOnly: true, secure: process.env.NODE_ENV === "production", sameSite: "lax", path: "/", maxAge: 0 });
    response.cookies.set(CSRF_COOKIE, "", { secure: process.env.NODE_ENV === "production", sameSite: "lax", path: "/", maxAge: 0 });
    return response;
  }
}
