"use client";

import { ShieldCheck, Radio, X, Server, Globe } from "lucide-react";

interface ActionSimulationModalProps {
  isOpen: boolean;
  onClose: () => void;
  actionDetails?: any;
}

export default function ActionSimulationModal({ isOpen, onClose, actionDetails }: ActionSimulationModalProps) {
  if (!isOpen) return null;

  const data = actionDetails || {
    target_host: "—",
    blocked_ip: "—",
    containment_type: "Containment simulation",
    safety_banner: "SIMULATION MODE — NO REAL INFRASTRUCTURE MODIFIED",
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      style={{
        position: "fixed",
        inset: 0,
        zIndex: 50,
        background: "rgba(23,25,27,0.45)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: 16,
      }}
      onClick={onClose}
    >
      <div
        className="panel"
        style={{ width: "100%", maxWidth: 460, background: "var(--surface)" }}
        onClick={(event) => event.stopPropagation()}
      >
        <div className="panel-head">
          <div style={{ display: "flex", alignItems: "center", gap: 7 }}>
            <Radio style={{ width: 13, height: 13, color: "var(--warn)" }} />
            <span className="panel-title">Simulated action</span>
          </div>
          <button className="btn btn-sm" onClick={onClose} aria-label="Close">
            <X style={{ width: 12, height: 12 }} />
          </button>
        </div>

        <div style={{ padding: 14, display: "flex", flexDirection: "column", gap: 12 }}>
          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: 6,
              padding: "8px 10px",
              background: "var(--warn-soft)",
              border: "1px solid #dcc79a",
              borderRadius: 2,
              color: "var(--warn)",
              fontSize: 11,
              fontWeight: 600,
            }}
          >
            <ShieldCheck style={{ width: 13, height: 13, flexShrink: 0 }} />
            <span>{data.safety_banner || "SIMULATION MODE — NO REAL INFRASTRUCTURE MODIFIED"}</span>
          </div>

          <table className="data-table">
            <tbody>
              <tr>
                <td style={{ color: "var(--muted)", width: 130 }}>Target host</td>
                <td className="mono" style={{ fontWeight: 600 }}>
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                    <Server style={{ width: 11, height: 11, color: "var(--muted)" }} />
                    {data.target_host}
                  </span>
                </td>
              </tr>
              <tr>
                <td style={{ color: "var(--muted)" }}>Source IP</td>
                <td className="mono" style={{ fontWeight: 600 }}>
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                    <Globe style={{ width: 11, height: 11, color: "var(--muted)" }} />
                    {data.blocked_ip}
                  </span>
                </td>
              </tr>
              <tr>
                <td style={{ color: "var(--muted)" }}>Containment type</td>
                <td style={{ fontWeight: 600 }}>{data.containment_type}</td>
              </tr>
              <tr>
                <td style={{ color: "var(--muted)" }}>Execution status</td>
                <td>
                  <span className="badge badge-ok">SUCCESS (SIMULATED)</span>
                </td>
              </tr>
            </tbody>
          </table>

          <button className="btn btn-primary" onClick={onClose} style={{ width: "100%" }}>
            Acknowledge simulation
          </button>
        </div>
      </div>
    </div>
  );
}
