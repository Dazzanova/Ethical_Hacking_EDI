import { NextResponse } from "next/server";
import * as oidc from "openid-client";
import { createTransactionCookie, callbackUrl, oidcConfiguration, CSRF_COOKIE, SESSION_COOKIE, TRANSACTION_COOKIE } from "@/lib/auth";

export const dynamic = "force-dynamic";

export async function GET() {
  try {
    const config = await oidcConfiguration();
    const state = oidc.randomState();
    const nonce = oidc.randomNonce();
    const verifier = oidc.randomPKCECodeVerifier();
    const challenge = await oidc.calculatePKCECodeChallenge(verifier);
    const url = oidc.buildAuthorizationUrl(config, {
      redirect_uri: callbackUrl(),
      response_type: "code",
      scope: process.env.CAIRA_OIDC_SCOPES || "openid profile email",
      state,
      nonce,
      code_challenge: challenge,
      code_challenge_method: "S256",
    });
    const response = NextResponse.redirect(url);
    response.cookies.set(TRANSACTION_COOKIE, await createTransactionCookie(state, nonce, verifier), {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/api/auth/callback",
      maxAge: 300,
    });
    response.cookies.delete(SESSION_COOKIE);
    response.cookies.delete(CSRF_COOKIE);
    return response;
  } catch (error) {
    console.error("OIDC login initialization failed", error);
    return NextResponse.json({ detail: "Identity provider login is unavailable" }, { status: 503 });
  }
}
