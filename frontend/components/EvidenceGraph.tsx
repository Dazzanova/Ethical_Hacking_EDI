"use client";

import { ShieldAlert, Layers, BrainCircuit, SlidersHorizontal, CheckCircle2, AlertCircle } from "lucide-react";
import TrustBadge from "./TrustBadge";

interface EvidenceGraphProps {
  alertId?: string;
  alertType?: string;
  evidenceItems?: any[];
  confidence?: number;
  decision?: any;
}

function Node({
  icon: Icon,
  label,
  value,
  note,
  badge,
}: {
  icon: any;
  label: string;
  value: string;
  note?: string;
  badge?: string;
}) {
  return (
    <div
      style={{
        flex: "1 1 150px",
        minWidth: 0,
        background: "var(--surface)",
        border: "1px solid var(--rule)",
        borderRadius: 2,
        padding: "10px 11px",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 5, marginBottom: 6 }}>
        <Icon style={{ width: 12, height: 12, color: "var(--signal)" }} />
        <span className="eyebrow" style={{ fontSize: 9 }}>{label}</span>
      </div>
      <div style={{ fontSize: 12, fontWeight: 600, color: "var(--ink)", wordBreak: "break-word" }}>
        {value}
      </div>
      {note && <div style={{ fontSize: 10, color: "var(--muted)", marginTop: 2 }}>{note}</div>}
      {badge && <div style={{ marginTop: 5 }}><span className="badge">{badge}</span></div>}
    </div>
  );
}

export default function EvidenceGraph({
  alertId,
  alertType,
  evidenceItems = [],
  confidence,
  decision,
}: EvidenceGraphProps) {
  const hasData = alertId || evidenceItems.length > 0 || confidence !== undefined;

  if (!hasData) {
    return (
      <div className="empty">
        <strong>No evidence lineage yet</strong>
        Ingest an alert and run an investigation to build the evidence chain.
      </div>
    );
  }

  const cls = decision?.classification;

  return (
    <div>
      <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 8 }}>
        <Layers style={{ width: 13, height: 13, color: "var(--muted)" }} />
        <span className="eyebrow">Traceable evidence lineage</span>
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "stretch" }}>
        <Node
          icon={ShieldAlert}
          label="Alert source"
          value={alertId || "—"}
          note={alertType || "Alert telemetry"}
        />

        <div
          style={{
            flex: "1 1 220px",
            minWidth: 0,
            background: "var(--surface-2)",
            border: "1px solid var(--rule)",
            borderRadius: 2,
            padding: "8px 9px",
            display: "flex",
            flexDirection: "column",
            gap: 5,
          }}
        >
          <span className="eyebrow" style={{ fontSize: 9 }}>
            Evidence items ({evidenceItems.length})
          </span>
          {evidenceItems.length === 0 && (
            <span style={{ fontSize: 10.5, color: "var(--muted)" }}>No evidence gathered</span>
          )}
          {evidenceItems.slice(0, 4).map((item, idx) => (
            <div
              key={idx}
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
                padding: "4px 6px",
                background: "var(--surface)",
                border: "1px solid var(--rule)",
                borderRadius: 2,
              }}
            >
              <span style={{ fontSize: 10.5, color: "var(--ink-2)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                {item.tool_name}
              </span>
              <TrustBadge tier={item.trust_tier} weight={item.trust_weight} />
            </div>
          ))}
          {evidenceItems.length > 4 && (
            <span style={{ fontSize: 9.5, color: "var(--muted)" }}>
              +{evidenceItems.length - 4} more
            </span>
          )}
        </div>

        <Node
          icon={BrainCircuit}
          label="Aggregate confidence"
          value={confidence !== undefined ? confidence.toFixed(2) : "—"}
          note="Weighted trust model"
        />

        <Node
          icon={SlidersHorizontal}
          label="Classification"
          value={cls || "PENDING"}
          note="Threshold rule matched"
        />

        <Node
          icon={CheckCircle2}
          label="Controlled action"
          value={decision?.action || "NO ACTION"}
          note={decision?.action ? "Simulation-default path" : undefined}
        />
      </div>

      {!decision && (
        <div style={{ display: "flex", alignItems: "center", gap: 5, marginTop: 8, fontSize: 10, color: "var(--muted)" }}>
          <AlertCircle style={{ width: 11, height: 11 }} />
          Decision fields populate after the investigation completes.
        </div>
      )}
    </div>
  );
}
