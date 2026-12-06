"use client";

import Link from "next/link";
import { ArrowRight, BrainCircuit, CheckCircle2, FileSearch, Hash, Lock, ShieldAlert } from "lucide-react";
import { useConfidencePolicy } from "@/lib/useConfidencePolicy";
import { PageHeader, Panel, Badge } from "@/components/ui";

const STEPS = [
  { id: "01", label: "Ingest", text: "Normalize the raw alert into the standard schema." },
  { id: "02", label: "Collect", text: "Execute log, threat-intel, and asset-criticality lookups against the database." },
  { id: "03", label: "Weight", text: "Assign each evidence item a trust tier before it contributes to the score." },
  { id: "04", label: "Aggregate", text: "Compute the weighted trust score and compare it with the active policy." },
  { id: "05", label: "Act", text: "Contain in simulation, escalate to Tier-2, or log and monitor." },
  { id: "06", label: "Audit", text: "Append the decision and any override to the SHA-256 hash chain." },
];

export default function MethodPage() {
  const policy = useConfidencePolicy();

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 1000 }}>
      <PageHeader
        eyebrow="System"
        title="Method and limits"
        subtitle="CAIRA is an evidence-gated incident-response workbench. The design goal is not fluent analysis; it is a decision path whose basis can be inspected, reproduced, and audited."
      />

      <Panel title="Investigation pipeline">
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", gap: 8 }}>
          {STEPS.map((step) => (
            <div key={step.id} style={{ border: "1px solid var(--rule)", borderRadius: 2, padding: "9px 10px", background: "var(--surface)" }}>
              <div className="mono" style={{ fontSize: 9.5, color: "var(--muted)" }}>{step.id}</div>
              <div style={{ fontSize: 12, fontWeight: 600, marginTop: 1 }}>{step.label}</div>
              <div style={{ fontSize: 10, color: "var(--muted)", lineHeight: 1.5, marginTop: 3 }}>{step.text}</div>
            </div>
          ))}
        </div>
      </Panel>

      <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) minmax(260px, 1fr)", gap: 12, alignItems: "start" }}>
        <Panel title="Decision thresholds" meta="From the active policy">
          <table className="data-table">
            <thead>
              <tr>
                <th>Band</th>
                <th>Classification</th>
                <th>Default action</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td className="mono" style={{ fontSize: 10.5 }}>≥ {policy.malicious_threshold.toFixed(2)}</td>
                <td><Badge tone="danger">MALICIOUS</Badge></td>
                <td style={{ fontSize: 10.5 }}>Simulated containment</td>
              </tr>
              <tr>
                <td className="mono" style={{ fontSize: 10.5 }}>
                  {policy.uncertain_threshold.toFixed(2)}–{Math.max(0, policy.malicious_threshold - 0.01).toFixed(2)}
                </td>
                <td><Badge tone="warn">UNCERTAIN</Badge></td>
                <td style={{ fontSize: 10.5 }}>Tier-2 escalation</td>
              </tr>
              <tr>
                <td className="mono" style={{ fontSize: 10.5 }}>&lt; {policy.uncertain_threshold.toFixed(2)}</td>
                <td><Badge tone="ok">BENIGN</Badge></td>
                <td style={{ fontSize: 10.5 }}>Log and monitor</td>
              </tr>
            </tbody>
          </table>
          <p style={{ fontSize: 10.5, color: "var(--muted)", lineHeight: 1.55, marginTop: 8 }}>
            Thresholds come from <span className="mono">/evaluation/policy</span>. The defaults shown here are replaced by the
            backend values when the API is reachable.
          </p>
        </Panel>

        <Panel title="Evidence trust">
          <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
            {Object.entries(policy.trust_weights || {}).map(([tier, weight]) => (
              <div key={tier} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", borderBottom: "1px solid var(--rule)", paddingBottom: 5 }}>
                <span style={{ fontSize: 11 }}>{tier}</span>
                <span className="mono" style={{ fontSize: 11, fontWeight: 600 }}>{Number(weight).toFixed(1)}</span>
              </div>
            ))}
          </div>
          <p style={{ fontSize: 10.5, color: "var(--muted)", lineHeight: 1.55, marginTop: 8 }}>
            The weighted score is <span className="mono">Σ(score × weight) / Σ(weight)</span>. A high-confidence but
            untrusted source cannot dominate the decision.
          </p>
        </Panel>
      </div>

      <Panel title="Containment candidates">
        <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
          <div style={{ display: "flex", gap: 7, alignItems: "flex-start" }}>
            <ShieldAlert style={{ width: 12, height: 12, color: "var(--warn)", marginTop: 2, flexShrink: 0 }} />
            <span style={{ fontSize: 11, color: "var(--ink-2)", lineHeight: 1.55 }}>
              A candidate is created only when the final band is <span className="mono">UNCERTAIN</span> and the alert carries
              a reviewed severe technique. It is a prospective record, not an action.
            </span>
          </div>
          <div style={{ display: "flex", gap: 7, alignItems: "flex-start" }}>
            <CheckCircle2 style={{ width: 12, height: 12, color: "var(--ok)", marginTop: 2, flexShrink: 0 }} />
            <span style={{ fontSize: 11, color: "var(--ink-2)", lineHeight: 1.55 }}>
              A named tier-2 or admin approval authorises isolation at the uncertain threshold rather than the malicious
              threshold. The approval, actor, role, execution id, and overridden threshold are audited.
            </span>
          </div>
          <div style={{ display: "flex", gap: 7, alignItems: "flex-start" }}>
            <Lock style={{ width: 12, height: 12, color: "var(--warn)", marginTop: 2, flexShrink: 0 }} />
            <span style={{ fontSize: 11, color: "var(--ink-2)", lineHeight: 1.55 }}>
              Simulation remains the default. Real execution still requires an admin actor and the real-actions environment
              flag. Evaluation candidates are excluded from the operational queue.
            </span>
          </div>
        </div>
      </Panel>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))", gap: 12 }}>
        <Panel title="What the evaluation supports">
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {[
              "The implemented policy path behaves as specified on authored fixtures.",
              "Removing the evidence gate or corroboration changes measured unsafe containment.",
              "The audit chain can be verified and the external stream hash is unchanged by policy work.",
              "The containment-candidate workflow is covered by lifecycle and permission tests.",
            ].map((item) => (
              <div key={item} style={{ display: "flex", gap: 6, alignItems: "flex-start" }}>
                <CheckCircle2 style={{ width: 11, height: 11, color: "var(--ok)", marginTop: 2, flexShrink: 0 }} />
                <span style={{ fontSize: 10.5, color: "var(--ink-2)", lineHeight: 1.55 }}>{item}</span>
              </div>
            ))}
          </div>
        </Panel>

        <Panel title="What it does not support">
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {[
              "External validity: authored fixtures are not a representative SOC sample.",
              "Superiority over real systems: the baseline is a synthetic rule strawman.",
              "Operational containment benefit: time-to-containment and analyst workload are not measured here.",
              "Production accuracy under load, failure, or adversarial drift at scale.",
            ].map((item) => (
              <div key={item} style={{ display: "flex", gap: 6, alignItems: "flex-start" }}>
                <FileSearch style={{ width: 11, height: 11, color: "var(--muted)", marginTop: 2, flexShrink: 0 }} />
                <span style={{ fontSize: 10.5, color: "var(--muted)", lineHeight: 1.55 }}>{item}</span>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      <Panel title="Evidence and reproduction">
        <div style={{ display: "flex", flexDirection: "column", gap: 7, fontSize: 11, color: "var(--ink-2)", lineHeight: 1.6 }}>
          <div style={{ display: "flex", gap: 7, alignItems: "flex-start" }}>
            <Hash style={{ width: 12, height: 12, color: "var(--signal)", marginTop: 2, flexShrink: 0 }} />
            <span>
              The thesis chapter, evaluation notes, and reproduction commands live in <span className="mono">docs/</span>.
              The audit view shows the live hash chain; the evaluation view runs the authored suite.
            </span>
          </div>
          <div style={{ display: "flex", gap: 7, alignItems: "flex-start" }}>
            <BrainCircuit style={{ width: 12, height: 12, color: "var(--signal)", marginTop: 2, flexShrink: 0 }} />
            <span>
              Every claim in the chapter maps to a command and an artifact. Unverified success is not treated as evidence.
            </span>
          </div>
        </div>
        <div style={{ display: "flex", gap: 10, marginTop: 10, flexWrap: "wrap" }}>
          <Link href="/evaluation" className="btn" style={{ textDecoration: "none" }}>Open evaluation <ArrowRight style={{ width: 10, height: 10 }} /></Link>
          <Link href="/audit" className="btn" style={{ textDecoration: "none" }}>Inspect audit chain</Link>
          <Link href="/incidents" className="btn" style={{ textDecoration: "none" }}>Review candidates</Link>
        </div>
      </Panel>
    </div>
  );
}
