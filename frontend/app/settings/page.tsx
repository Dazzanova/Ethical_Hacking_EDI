"use client";

import Link from "next/link";
import { Cpu, Database, Lock, ShieldCheck } from "lucide-react";
import { PageHeader, Panel } from "@/components/ui";

function Row({
  icon: Icon,
  title,
  children,
}: {
  icon: any;
  title: string;
  children: React.ReactNode;
}) {
  return (
    <div style={{ display: "flex", alignItems: "flex-start", gap: 10, padding: "10px 0", borderBottom: "1px solid var(--rule)" }}>
      <Icon style={{ width: 15, height: 15, color: "var(--signal)", flexShrink: 0, marginTop: 2 }} />
      <div>
        <div style={{ fontSize: 12, fontWeight: 600 }}>{title}</div>
        <div style={{ fontSize: 10.5, color: "var(--muted)", lineHeight: 1.55, marginTop: 2 }}>{children}</div>
      </div>
    </div>
  );
}

export default function SettingsPage() {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 780 }}>
      <PageHeader
        eyebrow="System"
        title="Settings"
        subtitle="Configuration is environment-driven. This view reports the implemented safeguards; it does not expose provider credentials or mutate runtime policy."
      />

      <Panel title="Runtime" meta="Read-only view">
        <Row icon={Cpu} title="Model provider">
          Configured in the backend (<span className="mono">backend/config.yaml</span>): provider, model, base URL, and
          temperature. The frontend never receives the API key. The live evaluation runner is the only path that
          exercises a non-scripted model.
        </Row>
        <Row icon={Database} title="Persistence">
          SQLAlchemy over SQLite for local development and PostgreSQL for the container path. Schema changes are applied
          with Alembic; <span className="mono">alembic check</span> reports no pending operations at the evidence revision.
        </Row>
        <Row icon={ShieldCheck} title="Evidence trust">
          Verified <span className="mono">1.0</span>, corroborated <span className="mono">0.6</span>, untrusted{" "}
          <span className="mono">0.2</span>. The weighted score is compared against the active policy thresholds; the
          thresholds shown elsewhere in the UI are read from <span className="mono">/evaluation/policy</span>.
        </Row>
        <div style={{ display: "flex", alignItems: "flex-start", gap: 10, paddingTop: 10 }}>
          <Lock style={{ width: 15, height: 15, color: "var(--warn)", flexShrink: 0, marginTop: 2 }} />
          <div>
            <div style={{ fontSize: 12, fontWeight: 600, color: "var(--warn)" }}>Simulation safeguard</div>
            <div style={{ fontSize: 10.5, color: "var(--muted)", lineHeight: 1.55, marginTop: 2 }}>
              Containment is simulated by default. Real execution requires both an admin actor and{" "}
              <span className="mono">CAIRA_ALLOW_REAL_ACTIONS=true</span>. Tier-2 candidate approval authorises the
              policy override but does not bypass that guard.
            </div>
          </div>
        </div>
      </Panel>

      <Panel title="Scope of claims">
        <p style={{ fontSize: 11.5, color: "var(--muted)", lineHeight: 1.65 }}>
          The evaluation uses authored fixtures and a synthetic rule baseline. It supports claims about the implemented
          policy path and its measured behaviour on those fixtures. It does not establish external validity,
          production accuracy, or superiority over deployed incident-response systems.
        </p>
        <div style={{ marginTop: 8 }}>
          <Link href="/method" className="link" style={{ fontSize: 11.5 }}>Read the method and limits</Link>
        </div>
      </Panel>
    </div>
  );
}
