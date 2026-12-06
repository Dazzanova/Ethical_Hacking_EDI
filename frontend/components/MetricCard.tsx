"use client";

import { LucideIcon } from "lucide-react";

interface MetricCardProps {
  title: string;
  value: string | number;
  icon: LucideIcon;
  color?: "blue" | "red" | "amber" | "green" | "purple" | "cyan" | "rose" | "emerald" | "indigo";
  badge?: string;
  delta?: string;
  deltaDir?: "up" | "down" | "neutral";
}

const COLOR_MAP: Record<string, { color: string; tone: string }> = {
  blue: { color: "var(--signal)", tone: "info" },
  indigo: { color: "var(--signal)", tone: "info" },
  cyan: { color: "var(--signal)", tone: "info" },
  red: { color: "var(--danger)", tone: "danger" },
  rose: { color: "var(--danger)", tone: "danger" },
  amber: { color: "var(--warn)", tone: "warn" },
  green: { color: "var(--ok)", tone: "ok" },
  emerald: { color: "var(--ok)", tone: "ok" },
  purple: { color: "#5c5470", tone: "neutral" },
};

export default function MetricCard({
  title,
  value,
  icon: Icon,
  color = "blue",
  badge,
}: MetricCardProps) {
  const cfg = COLOR_MAP[color] ?? COLOR_MAP.blue;

  return (
    <div className="stat" style={{ display: "flex", flexDirection: "column", gap: 4 }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
        <span className="stat-label">{title}</span>
        <Icon style={{ width: 12, height: 12, color: cfg.color, flexShrink: 0 }} />
      </div>
      <div className="stat-value mono" style={{ color: cfg.color }}>
        {value}
      </div>
      {badge && (
        <div>
          <span className={`badge badge-${cfg.tone}`}>{badge}</span>
        </div>
      )}
    </div>
  );
}
