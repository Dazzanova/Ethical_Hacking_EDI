"use client";

import { FormEvent, useEffect, useState } from "react";

export default function SessionGate({ children }: { children: React.ReactNode }) {
  const [authenticated, setAuthenticated] = useState(false);
  const [checking, setChecking] = useState(true);
  const [token, setToken] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    let cancelled = false;
    fetch("/api/session", { cache: "no-store" })
      .then(async (response) => {
        if (response.ok) return true;
        const body = await response.json().catch(() => ({}));
        if (response.status !== 401 && !cancelled) {
          setError(typeof body.detail === "string" ? body.detail : "Session status is unavailable.");
        }
        return false;
      })
      .then((active) => {
        if (!cancelled) {
          setAuthenticated(active);
          setChecking(false);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setError("Could not reach the session service.");
          setChecking(false);
        }
      });
    return () => { cancelled = true; };
  }, []);

  const signIn = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSubmitting(true);
    setError("");
    try {
      const response = await fetch("/api/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
      });
      const body = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(body.detail || `Sign-in failed (${response.status})`);
      setAuthenticated(true);
      setToken("");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Sign-in failed.");
    } finally {
      setSubmitting(false);
    }
  };

  const signOut = async () => {
    await fetch("/api/session", { method: "DELETE" });
    setAuthenticated(false);
  };

  if (checking) {
    return <div className="empty" role="status">Checking secure session…</div>;
  }

  if (!authenticated) {
    return (
      <main style={{ minHeight: "100vh", display: "grid", placeItems: "center", padding: 20, background: "var(--surface-2)" }}>
        <form onSubmit={signIn} style={{ width: "min(100%, 380px)", display: "flex", flexDirection: "column", gap: 14, padding: 24, background: "var(--surface)", border: "1px solid var(--rule)", borderRadius: 4 }}>
          <div>
            <div className="eyebrow">CAIRA · Secure access</div>
            <h1 style={{ margin: "8px 0", fontSize: 22 }}>Incident response workbench</h1>
            <p style={{ color: "var(--muted)", fontSize: 13, lineHeight: 1.5 }}>Enter the access token configured by your administrator. API credentials remain server-side.</p>
          </div>
          <label style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 12 }}>
            Access token
            <input
              className="field"
              type="password"
              autoComplete="current-password"
              value={token}
              onChange={(event) => setToken(event.target.value)}
              required
            />
          </label>
          {error && <div role="alert" style={{ color: "var(--danger)", fontSize: 12 }}>{error}</div>}
          <button className="btn btn-primary" type="submit" disabled={submitting || !token}>
            {submitting ? "Signing in…" : "Sign in"}
          </button>
        </form>
      </main>
    );
  }

  return (
    <>
      {children}
      {process.env.NODE_ENV === "production" && (
        <button
          className="btn"
          onClick={signOut}
          style={{ position: "fixed", right: 12, bottom: 12, zIndex: 1000, boxShadow: "0 1px 6px rgba(0,0,0,.15)" }}
        >
          Sign out
        </button>
      )}
    </>
  );
}
