"use client";

import { useState, useEffect } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { RefreshCw, Clock, BookOpen } from "lucide-react";

const TITLES: Record<string, string> = {
  "/": "Triage",
  "/alerts": "Alerts",
  "/incidents": "Incidents",
  "/tier2": "Tier-2 Queue",
  "/evidence": "Evidence",
  "/reasoning": "Agent Reasoning",
  "/decisions": "Decisions",
  "/dashboard": "Metrics",
  "/evaluation": "Evaluation",
  "/scenarios": "Scenarios",
  "/reports": "Reports",
  "/audit": "Audit Trail",
  "/method": "Method & Limits",
  "/settings": "Settings",
};

function titleFor(pathname: string): string {
  if (TITLES[pathname]) return TITLES[pathname];
  if (pathname.startsWith("/investigate")) return "Investigation";
  return "Workbench";
}

export default function Topbar() {
  const pathname = usePathname();
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [timeStr, setTimeStr] = useState<string>("");

  useEffect(() => {
    const updateTime = () => {
      setTimeStr(new Date().toISOString().replace("T", " ").slice(0, 19) + "Z");
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  const handleRefresh = () => {
    setIsRefreshing(true);
    window.location.reload();
  };

  return (
    <header
      style={{
        height: 44,
        background: "var(--surface)",
        borderBottom: "1px solid var(--rule)",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        padding: "0 18px",
        position: "sticky",
        top: 0,
        zIndex: 20,
        flexShrink: 0,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0 }}>
        <span
          style={{
            fontSize: 10,
            fontFamily: "var(--font-mono)",
            color: "var(--muted)",
            letterSpacing: "0.06em",
          }}
        >
          CAIRA
        </span>
        <span style={{ color: "var(--rule-strong)", fontSize: 11 }}>/</span>
        <span style={{ fontSize: 12, fontWeight: 600, color: "var(--ink)", whiteSpace: "nowrap" }}>
          {titleFor(pathname)}
        </span>
      </div>

      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
        <div
          suppressHydrationWarning
          style={{
            display: "flex",
            alignItems: "center",
            gap: 5,
            fontSize: 10,
            color: "var(--muted)",
            fontFamily: "var(--font-mono)",
          }}
        >
          <Clock style={{ width: 11, height: 11 }} />
          <span suppressHydrationWarning>{timeStr || "—"}</span>
        </div>

        <Link
          href="/method"
          className="btn btn-sm"
          style={{ textDecoration: "none" }}
          title="Read the method, evidence, and limits"
        >
          <BookOpen style={{ width: 11, height: 11 }} />
          Method
        </Link>

        <span className="badge badge-warn" title="Containment is simulated unless an admin enables real actions">
          SIMULATION
        </span>

        <button
          onClick={handleRefresh}
          className="btn btn-sm"
          title="Reload this view"
          aria-label="Reload this view"
        >
          <RefreshCw
            style={{
              width: 11,
              height: 11,
              animation: isRefreshing ? "spin 0.6s linear infinite" : "none",
            }}
          />
        </button>
      </div>
    </header>
  );
}
