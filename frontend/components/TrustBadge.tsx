"use client";

interface TrustBadgeProps {
  tier: "VERIFIED" | "CORROBORATED" | "UNTRUSTED" | string;
  weight?: number;
  showIcon?: boolean;
}

const TIER_CONFIG: Record<string, { tone: string; label: string; defaultWeight: number }> = {
  VERIFIED: { tone: "ok", label: "Verified", defaultWeight: 1.0 },
  CORROBORATED: { tone: "info", label: "Corroborated", defaultWeight: 0.6 },
  UNTRUSTED: { tone: "warn", label: "Untrusted", defaultWeight: 0.2 },
};

export default function TrustBadge({ tier, weight }: TrustBadgeProps) {
  const key = tier?.toUpperCase() || "CORROBORATED";
  const cfg = TIER_CONFIG[key] ?? TIER_CONFIG.CORROBORATED;
  const displayWeight = weight !== undefined ? weight : cfg.defaultWeight;

  return (
    <span className={`badge badge-${cfg.tone}`} title={`Trust weight ${displayWeight.toFixed(1)}`}>
      {cfg.label}
      <span style={{ opacity: 0.65 }}>· {displayWeight.toFixed(1)}</span>
    </span>
  );
}
