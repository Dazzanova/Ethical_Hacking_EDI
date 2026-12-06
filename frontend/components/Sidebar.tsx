"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  ShieldAlert,
  LayoutDashboard,
  Layers,
  BrainCircuit,
  SlidersHorizontal,
  History,
  CheckCircle2,
  FlaskConical,
  FileText,
  Settings,
  UserCheck,
  Gauge,
  BookOpen,
} from "lucide-react";

const NAV_GROUPS = [
  {
    label: "Operate",
    items: [
      { name: "Triage", href: "/", icon: Gauge },
      { name: "Alerts", href: "/alerts", icon: ShieldAlert },
      { name: "Incidents", href: "/incidents", icon: Layers },
      { name: "Tier-2 Queue", href: "/tier2", icon: UserCheck },
    ],
  },
  {
    label: "Investigate",
    items: [
      { name: "Evidence", href: "/evidence", icon: FileText },
      { name: "Agent Reasoning", href: "/reasoning", icon: BrainCircuit },
      { name: "Decisions", href: "/decisions", icon: SlidersHorizontal },
    ],
  },
  {
    label: "Evaluate",
    items: [
      { name: "Metrics", href: "/dashboard", icon: LayoutDashboard },
      { name: "Evaluation", href: "/evaluation", icon: CheckCircle2 },
      { name: "Scenarios", href: "/scenarios", icon: FlaskConical },
      { name: "Reports", href: "/reports", icon: FileText },
    ],
  },
  {
    label: "System",
    items: [
      { name: "Audit Trail", href: "/audit", icon: History },
      { name: "Method & Limits", href: "/method", icon: BookOpen },
      { name: "Settings", href: "/settings", icon: Settings },
    ],
  },
];

export default function Sidebar() {
  const pathname = usePathname();

  return (
    <aside className="sidebar">
      <div
        style={{
          padding: "13px 12px",
          borderBottom: "1px solid var(--rule)",
          display: "flex",
          alignItems: "center",
          gap: 9,
        }}
      >
        <div
          style={{
            width: 28,
            height: 28,
            borderRadius: 2,
            background: "var(--ink)",
            color: "var(--surface)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            flexShrink: 0,
            fontFamily: "var(--font-mono)",
            fontSize: 13,
            fontWeight: 600,
          }}
        >
          C
        </div>
        <div className="brand-text" style={{ minWidth: 0 }}>
          <div style={{ fontSize: 13, fontWeight: 700, letterSpacing: "0.07em", lineHeight: 1.1 }}>
            CAIRA
          </div>
          <div
            style={{
              fontSize: 9.5,
              color: "var(--muted)",
              fontFamily: "var(--font-mono)",
              marginTop: 2,
              whiteSpace: "nowrap",
            }}
          >
            Incident workbench
          </div>
        </div>
      </div>

      <nav style={{ flex: 1, overflowY: "auto", padding: "8px 6px" }}>
        {NAV_GROUPS.map((group) => (
          <div key={group.label} style={{ marginBottom: 14 }}>
            <div
              className="nav-group-label"
              style={{
                fontSize: 9,
                fontFamily: "var(--font-mono)",
                color: "var(--muted)",
                textTransform: "uppercase",
                letterSpacing: "0.11em",
                fontWeight: 600,
                padding: "4px 8px 5px",
              }}
            >
              {group.label}
            </div>
            {group.items.map((item) => {
              const isActive =
                item.href === "/"
                  ? pathname === "/"
                  : pathname === item.href || pathname.startsWith(item.href + "/");
              const Icon = item.icon;
              return (
                <Link
                  key={item.name}
                  href={item.href}
                  className="nav-link"
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: 8,
                    padding: "5px 8px",
                    borderRadius: 2,
                    fontSize: 12,
                    fontWeight: isActive ? 600 : 400,
                    color: isActive ? "var(--ink)" : "var(--muted)",
                    background: isActive ? "var(--surface)" : "transparent",
                    borderLeft: isActive ? "2px solid var(--signal)" : "2px solid transparent",
                    textDecoration: "none",
                    marginBottom: 1,
                  }}
                >
                  <Icon
                    style={{
                      width: 13,
                      height: 13,
                      color: isActive ? "var(--signal)" : "var(--muted)",
                      flexShrink: 0,
                    }}
                  />
                  <span className="nav-label">{item.name}</span>
                </Link>
              );
            })}
          </div>
        ))}
      </nav>

      <div
        style={{
          padding: "8px 10px",
          borderTop: "1px solid var(--rule)",
          background: "var(--surface)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <span className="status-dot warn" />
          <div className="sidebar-foot-text">
            <div
              style={{
                fontSize: 9.5,
                fontWeight: 600,
                color: "var(--warn)",
                letterSpacing: "0.05em",
                fontFamily: "var(--font-mono)",
              }}
            >
              SIMULATION DEFAULT
            </div>
            <div style={{ fontSize: 9, color: "var(--muted)", marginTop: 1 }}>
              Real actions require admin + env flag
            </div>
          </div>
        </div>
      </div>
    </aside>
  );
}
