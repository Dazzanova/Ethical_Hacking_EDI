"use client";

import Link from "next/link";
import { ReactNode } from "react";

export type Tone = "neutral" | "info" | "danger" | "warn" | "ok";

const TONE_CLASS: Record<Tone, string> = {
  neutral: "badge",
  info: "badge badge-info",
  danger: "badge badge-danger",
  warn: "badge badge-warn",
  ok: "badge badge-ok",
};

const TONE_COLOR: Record<Tone, string> = {
  neutral: "var(--ink-2)",
  info: "var(--signal)",
  danger: "var(--danger)",
  warn: "var(--warn)",
  ok: "var(--ok)",
};

export function PageHeader({
  title,
  subtitle,
  eyebrow,
  actions,
}: {
  title: string;
  subtitle?: ReactNode;
  eyebrow?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="page-head">
      <div>
        {eyebrow && <div className="eyebrow" style={{ marginBottom: 4 }}>{eyebrow}</div>}
        <h1 className="page-title">{title}</h1>
        {subtitle && <p className="page-sub">{subtitle}</p>}
      </div>
      {actions && <div className="toolbar" style={{ justifyContent: "flex-end" }}>{actions}</div>}
    </div>
  );
}

export function Panel({
  title,
  meta,
  actions,
  children,
  flush = false,
  bodyStyle,
}: {
  title?: ReactNode;
  meta?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  flush?: boolean;
  bodyStyle?: React.CSSProperties;
}) {
  return (
    <section className="panel">
      {(title || actions) && (
        <div className="panel-head">
          <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
            {title && <span className="panel-title">{title}</span>}
            {meta && <span style={{ fontSize: 10.5, color: "var(--muted)" }}>{meta}</span>}
          </div>
          {actions}
        </div>
      )}
      <div className={flush ? "panel-flush" : "panel-body"} style={bodyStyle}>
        {children}
      </div>
    </section>
  );
}

export function Stat({
  label,
  value,
  note,
  tone = "neutral",
  mono = true,
}: {
  label: string;
  value: ReactNode;
  note?: ReactNode;
  tone?: Tone;
  mono?: boolean;
}) {
  return (
    <div className="stat">
      <div className="stat-label">{label}</div>
      <div
        className={mono ? "stat-value mono" : "stat-value"}
        style={{ color: tone === "neutral" ? "var(--ink)" : TONE_COLOR[tone] }}
      >
        {value}
      </div>
      {note && <div className="stat-note">{note}</div>}
    </div>
  );
}

export function Badge({
  children,
  tone = "neutral",
  className,
  title,
}: {
  children: ReactNode;
  tone?: Tone;
  className?: string;
  title?: string;
}) {
  return (
    <span className={className || TONE_CLASS[tone]} title={title}>
      {children}
    </span>
  );
}

export function Empty({
  title,
  children,
  action,
}: {
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="empty">
      <strong>{title}</strong>
      {children}
      {action && <div style={{ marginTop: 10 }}>{action}</div>}
    </div>
  );
}

export function SectionLabel({ children, right }: { children: ReactNode; right?: ReactNode }) {
  return (
    <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
      <div className="divider-label" style={{ flex: 1 }}>
        <span className="eyebrow" style={{ whiteSpace: "nowrap" }}>{children}</span>
      </div>
      {right}
    </div>
  );
}

export function DocLink({ href, children }: { href: string; children: ReactNode }) {
  return <Link href={href} className="link">{children}</Link>;
}

export function toneForClassification(value?: string): Tone {
  if (value === "MALICIOUS") return "danger";
  if (value === "UNCERTAIN") return "warn";
  if (value === "BENIGN") return "ok";
  return "neutral";
}

export function toneForSeverity(value?: string): Tone {
  if (value === "CRITICAL") return "danger";
  if (value === "HIGH") return "warn";
  if (value === "MEDIUM") return "info";
  if (value === "LOW") return "ok";
  return "neutral";
}

export function formatTime(value?: string | null): string {
  if (!value) return "—";
  const normalized = value.includes("T") ? value : value.replace(" ", "T");
  const date = new Date(normalized);
  if (Number.isNaN(date.getTime())) return value;
  return date.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

export function pct(value: number | null | undefined, digits = 0): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  return `${(value * 100).toFixed(digits)}%`;
}

export function fixed(value: number | null | undefined, digits = 2): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  return value.toFixed(digits);
}
