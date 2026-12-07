import * as oidc from "openid-client";

async function main() {
  const issuer = process.env.CAIRA_OIDC_ISSUER;
  const clientId = process.env.CAIRA_OIDC_CLIENT_ID;
  const clientSecret = process.env.CAIRA_OIDC_CLIENT_SECRET;
  const redirectUri = process.env.CAIRA_OIDC_REDIRECT_URI;
  if (!issuer || !clientId || !clientSecret || !redirectUri) {
    throw new Error("Set CAIRA_OIDC_ISSUER, CAIRA_OIDC_CLIENT_ID, CAIRA_OIDC_CLIENT_SECRET, and CAIRA_OIDC_REDIRECT_URI");
  }

  const config = await oidc.discovery(new URL(issuer), clientId, clientSecret);
  const metadata = config.serverMetadata();
  if (metadata.issuer !== issuer.trim()) {
    throw new Error(`Provider issuer mismatch: discovered ${metadata.issuer}`);
  }
  if (!metadata.authorization_endpoint || !metadata.token_endpoint || !metadata.jwks_uri) {
    throw new Error("Provider metadata is missing an authorization, token, or JWKS endpoint");
  }
  const redirect = new URL(redirectUri);
  if (redirect.protocol !== "https:" && process.env.NODE_ENV === "production") {
    throw new Error("Production redirect URI must use HTTPS");
  }
  console.log(JSON.stringify({
    ok: true,
    issuer: metadata.issuer,
    authorization_endpoint: metadata.authorization_endpoint,
    token_endpoint: metadata.token_endpoint,
    jwks_uri: metadata.jwks_uri,
    redirect_uri: redirectUri,
    note: "Discovery and client configuration verified. Complete a browser login to exercise the provider's user, MFA, and role-claim policies.",
  }, null, 2));
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : "OIDC live check failed");
  process.exitCode = 1;
});
