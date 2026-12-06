"use client";

import { useConfidencePolicy } from "@/lib/useConfidencePolicy";

interface ConfidenceGaugeProps {
  confidence: number;
  classification?: string;
  showLabels?: boolean;
}

export default function ConfidenceGauge({
  confidence,
  classification,
  showLabels = true,
}: ConfidenceGaugeProps) {
  const policy = useConfidencePolicy();
  const scorePct = Math.max(0, Math.min(100, Math.round((confidence || 0) * 100)));
  const uncertainPct = Math.max(0, Math.min(100, policy.uncertain_threshold * 100));
  const maliciousPct = Math.max(0, Math.min(100, policy.malicious_threshold * 100));

  const label =
    classification ||
    (confidence >= policy.malicious_threshold
      ? "MALICIOUS"
      : confidence >= policy.uncertain_threshold
        ? "UNCERTAIN"
        : "BENIGN");

  const tone =
    label === "MALICIOUS" ? "danger" : label === "UNCERTAIN" ? "warn" : label === "BENIGN" ? "ok" : "neutral";

  return (
    <div className="panel" style={{ padding: "12px 14px" }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 10 }}>
        <span className="eyebrow">Calibrated confidence</span>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span className="mono" style={{ fontSize: 16, fontWeight: 600 }}>
            {(confidence || 0).toFixed(2)}
          </span>
          <span className={`badge badge-${tone}`}>{label}</span>
        </div>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: `${uncertainPct}fr ${Math.max(0.01, maliciousPct - uncertainPct)}fr ${Math.max(0.01, 100 - maliciousPct)}fr`,
          fontSize: 9,
          fontFamily: "var(--font-mono)",
          color: "var(--muted)",
          marginBottom: 4,
        }}
      >
        <span style={{ color: "var(--ok)" }}>BENIGN</span>
        <span style={{ color: "var(--warn)", textAlign: "center" }}>UNCERTAIN</span>
        <span style={{ color: "var(--danger)", textAlign: "right" }}>MALICIOUS</span>
      </div>

      <div className="meter-track" style={{ height: 7 }}>
        <div style={{ position: "absolute", inset: 0, background: "var(--ok-soft)" }} />
        <div
          style={{
            position: "absolute",
            left: `${uncertainPct}%`,
            width: `${Math.max(0, maliciousPct - uncertainPct)}%`,
            top: 0,
            bottom: 0,
            background: "var(--warn-soft)",
          }}
        />
        <div
          style={{
            position: "absolute",
            left: `${maliciousPct}%`,
            right: 0,
            top: 0,
            bottom: 0,
            background: "var(--danger-soft)",
          }}
        />
        <div
          className="meter-fill"
          style={{
            width: `${scorePct}%`,
            background:
              label === "MALICIOUS"
                ? "var(--danger)"
                : label === "UNCERTAIN"
                  ? "var(--warn)"
                  : "var(--ok)",
            opacity: 0.7,
            transition: "width 0.2s ease",
          }}
        />
        <div style={{ position: "absolute", left: `${uncertainPct}%`, top: 0, bottom: 0, width: 1, background: "var(--surface)" }} />
        <div style={{ position: "absolute", left: `${maliciousPct}%`, top: 0, bottom: 0, width: 1, background: "var(--surface)" }} />
      </div>

      {showLabels && (
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            fontSize: 9,
            color: "var(--muted)",
            fontFamily: "var(--font-mono)",
            marginTop: 4,
          }}
        >
          <span>0.00</span>
          <span>
            {policy.uncertain_threshold.toFixed(2)} / {policy.malicious_threshold.toFixed(2)}
          </span>
          <span>1.00</span>
        </div>
      )}
    </div>
  );
}
