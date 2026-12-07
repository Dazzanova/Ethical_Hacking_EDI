"use client";

import { createContext, useContext, useEffect, useState } from "react";

export type Operator = { id: string; name: string; role: "analyst" | "tier2" | "admin" };
const OperatorContext = createContext<Operator | null>(null);
export const useOperator = () => useContext(OperatorContext);

type SessionStatus = { authenticated: boolean; operator?: Operator; csrfToken?: string };

export default function SessionGate({ children }: { children: React.ReactNode }) {
  const [session, setSession] = useState<SessionStatus>({ authenticated: false });
  const [checking, setChecking] = useState(true);


  useEffect(() => {
    let cancelled = false;
    fetch("/api/session", { cache: "no-store" })
      .then(async (response) => {
        if (!response.ok) return { authenticated: false } as SessionStatus;
        return response.json() as Promise<SessionStatus>;
      })
      .then((status) => { if (!cancelled) setSession(status); })
      .catch(() => { if (!cancelled) setSession({ authenticated: false }); })
      .finally(() => { if (!cancelled) setChecking(false); });
    return () => { cancelled = true; };
  }, []);

  const signOut = async () => {
    try {
      const response = await fetch("/api/auth/logout", {
        method: "POST",
        headers: { "X-CSRF-Token": session.csrfToken || "" },
      });
      if (response.ok) {
        const result = await response.json() as { logoutUrl?: string | null };
        if (result.logoutUrl) window.location.assign(result.logoutUrl);
      }
    } finally {
      setSession({ authenticated: false });
    }
  };

  if (checking) return <div className="empty" role="status">Checking secure session…</div>;

  if (!session.authenticated) {
    return (
      <main style={{ minHeight: "100vh", display: "grid", placeItems: "center", padding: 20, background: "var(--surface-2)" }}>
        <section style={{ width: "min(100%, 420px)", display: "flex", flexDirection: "column", gap: 14, padding: 24, background: "var(--surface)", border: "1px solid var(--rule)", borderRadius: 4 }}>
          <div>
            <div className="eyebrow">CAIRA · Operator access</div>
            <h1 style={{ margin: "8px 0", fontSize: 22 }}>Incident response workbench</h1>
            <p style={{ color: "var(--muted)", fontSize: 13, lineHeight: 1.5 }}>
              Sign in with your organization identity provider. Your identity and assigned role are recorded with operational actions.
            </p>
          </div>

          <a className="btn btn-primary" href="/api/auth/login" style={{ textAlign: "center", textDecoration: "none" }}>
            Continue with organization sign-in
          </a>
        </section>
      </main>
    );
  }

  return (
    <>
      <OperatorContext.Provider value={session.operator || null}>
        {children}
      </OperatorContext.Provider>
      <div style={{ position: "fixed", right: 12, bottom: 12, zIndex: 1000, display: "flex", alignItems: "center", gap: 10, padding: "7px 10px", background: "var(--surface)", border: "1px solid var(--rule)", borderRadius: 4, boxShadow: "0 1px 6px rgba(0,0,0,.15)" }}>
        <span title={session.operator?.id} style={{ fontSize: 11, color: "var(--muted)" }}>
          {session.operator?.name} · {session.operator?.role}
        </span>
        <button className="btn btn-sm" onClick={signOut}>Sign out</button>
      </div>
    </>
  );
}
