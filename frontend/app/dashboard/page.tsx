"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { Activity, ArrowRight, ShieldAlert } from "lucide-react";
import {
  PieChart,
  Pie,
  Cell,
  ResponsiveContainer,
  Tooltip,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  LineChart,
  Line,
  Legend,
} from "recharts";
import MetricCard from "@/components/MetricCard";
import { fetchAllDecisions, fetchMetrics } from "@/lib/api";
import { Badge, Empty, PageHeader, Panel, formatTime, toneForSeverity } from "@/components/ui";

const SIGNAL = "#1f5c99";
const DANGER = "#a63a32";
const WARN = "#94620f";
const OK = "#2f6b4f";
const RULE = "#d9d7cf";
const MUTED = "#6f747a";

const TOOLTIP = {
  backgroundColor: "#fbfaf6",
  border: `1px solid ${RULE}`,
  borderRadius: 2,
  fontSize: 11,
  color: "#17191b",
};

const CONFIDENCE_BANDS = [
  { band: "0.0–0.2", min: 0, max: 0.2 },
  { band: "0.2–0.4", min: 0.2, max: 0.4 },
  { band: "0.4–0.6", min: 0.4, max: 0.6 },
  { band: "0.6–0.8", min: 0.6, max: 0.8 },
  { band: "0.8–1.0", min: 0.8, max: 1.01 },
];

export default function MetricsPage() {
  const [metrics, setMetrics] = useState<any>(null);
  const [decisions, setDecisions] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const [metricsResult, decisionsResult] = await Promise.allSettled([
        fetchMetrics(),
        fetchAllDecisions(),
      ]);
      if (cancelled) return;
      if (metricsResult.status === "fulfilled") setMetrics(metricsResult.value);
      if (decisionsResult.status === "fulfilled") setDecisions(decisionsResult.value || []);
      if (metricsResult.status === "rejected" && decisionsResult.status === "rejected") {
        setError("The backend is unreachable, so no operational metrics are available.");
      }
      setLoading(false);
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const stats = metrics?.statistics || {};
  const dist = metrics?.distributions || {};
  const recentIncidents = metrics?.recent_incidents || [];

  const confidenceBands = CONFIDENCE_BANDS.map((band) => ({
    band: band.band,
    count: decisions.filter((d) => (d.confidence ?? 0) >= band.min && (d.confidence ?? 0) < band.max).length,
  }));

  const timelineMap = new Map<string, { t: string; mal: number; unc: number; ben: number }>();
  for (const decision of decisions) {
    const raw = decision.timestamp;
    if (!raw) continue;
    const key = String(raw).slice(0, 13);
    const entry = timelineMap.get(key) || { t: key.replace("T", " ").slice(5), mal: 0, unc: 0, ben: 0 };
    if (decision.classification === "MALICIOUS") entry.mal += 1;
    else if (decision.classification === "UNCERTAIN") entry.unc += 1;
    else entry.ben += 1;
    timelineMap.set(key, entry);
  }
  const timelineData = Array.from(timelineMap.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .slice(-14)
    .map(([, value]) => value);

  const actionCounts = new Map<string, number>();
  for (const decision of decisions) {
    const action = decision.action || "UNRECORDED";
    actionCounts.set(action, (actionCounts.get(action) || 0) + 1);
  }
  const actionData = Array.from(actionCounts.entries())
    .map(([action, count]) => ({ action, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 6);

  const classificationTotal = (dist.classification || []).reduce((sum: number, item: any) => sum + (item.value || 0), 0);
  const trustTotal = (dist.trust_tiers || []).reduce((sum: number, item: any) => sum + (item.value || 0), 0);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 1240 }}>
      <PageHeader
        eyebrow="Evaluate"
        title="Operational metrics"
        subtitle="Computed from operational alerts, evidence, decisions, and the audit chain. Evaluation-generated records are excluded from every count on this page."
        actions={
          <>
            <Link href="/incidents" className="btn">
              Incidents
            </Link>
            <Link href="/alerts" className="btn btn-primary">
              <ShieldAlert style={{ width: 11, height: 11 }} />
              Ingest alert
            </Link>
          </>
        }
      />

      {error && (
        <div style={{ padding: "8px 11px", background: "var(--danger-soft)", border: "1px solid #d9b3ad", color: "var(--danger)", fontSize: 11.5 }}>
          {error}
        </div>
      )}

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", gap: 8 }}>
        <MetricCard title="Total alerts" value={loading ? "—" : stats.total_alerts ?? 0} icon={ShieldAlert} color="blue" />
        <MetricCard title="Active investigations" value={loading ? "—" : stats.active_investigations ?? 0} icon={Activity} color="indigo" />
        <MetricCard title="Malicious" value={loading ? "—" : stats.malicious_incidents ?? 0} icon={ShieldAlert} color="rose" badge="CONTAIN" />
        <MetricCard title="Uncertain" value={loading ? "—" : stats.uncertain_incidents ?? 0} icon={Activity} color="amber" badge="ESCALATE" />
        <MetricCard title="Benign" value={loading ? "—" : stats.benign_incidents ?? 0} icon={Activity} color="green" badge="MONITOR" />
        <MetricCard title="Avg confidence" value={loading ? "—" : (stats.average_confidence ?? 0).toFixed(2)} icon={Activity} color="cyan" />
        <MetricCard title="Audit completeness" value={loading ? "—" : `${((stats.audit_completeness ?? 0) * 100).toFixed(0)}%`} icon={Activity} color="purple" />
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: 10 }}>
        <Panel title="Classification" meta={`${classificationTotal} decisions`}>
          <div style={{ height: 180 }}>
            {classificationTotal === 0 ? (
              <div className="empty">No decisions recorded yet.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={dist.classification || []}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={42}
                    outerRadius={64}
                    paddingAngle={2}
                    stroke="#fbfaf6"
                    strokeWidth={1}
                    isAnimationActive={false}
                  >
                    {(dist.classification || []).map((entry: any, index: number) => (
                      <Cell key={index} fill={entry.color || SIGNAL} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={TOOLTIP} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
        </Panel>

        <Panel title="Evidence trust tiers" meta={`${trustTotal} evidence items`}>
          <div style={{ height: 180 }}>
            {trustTotal === 0 ? (
              <div className="empty">No evidence collected yet.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={dist.trust_tiers || []}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={42}
                    outerRadius={64}
                    paddingAngle={2}
                    stroke="#fbfaf6"
                    strokeWidth={1}
                    isAnimationActive={false}
                  >
                    {(dist.trust_tiers || []).map((entry: any, index: number) => (
                      <Cell key={index} fill={entry.color || SIGNAL} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={TOOLTIP} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
        </Panel>

        <Panel title="Confidence bands" meta={`${decisions.length} decision records`}>
          <div style={{ height: 180 }}>
            {decisions.length === 0 ? (
              <div className="empty">No decision records to band.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={confidenceBands} margin={{ top: 6, right: 6, left: -22, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="2 3" stroke={RULE} vertical={false} />
                  <XAxis dataKey="band" fontSize={9} tick={{ fill: MUTED }} tickLine={false} axisLine={{ stroke: RULE }} />
                  <YAxis fontSize={9} tick={{ fill: MUTED }} tickLine={false} axisLine={false} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP} />
                  <Bar dataKey="count" fill={SIGNAL} radius={[1, 1, 0, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </Panel>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1.6fr) minmax(260px, 1fr)", gap: 10 }}>
        <Panel title="Decision timeline" meta="Grouped by hour from recorded decisions">
          <div style={{ height: 190 }}>
            {timelineData.length === 0 ? (
              <div className="empty">No timestamped decisions yet.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={timelineData} margin={{ top: 6, right: 8, left: -22, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="2 3" stroke={RULE} vertical={false} />
                  <XAxis dataKey="t" fontSize={9} tick={{ fill: MUTED }} tickLine={false} axisLine={{ stroke: RULE }} />
                  <YAxis fontSize={9} tick={{ fill: MUTED }} tickLine={false} axisLine={false} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP} />
                  <Legend wrapperStyle={{ fontSize: 10, color: MUTED }} />
                  <Line type="monotone" dataKey="mal" stroke={DANGER} strokeWidth={1.5} dot={false} name="Malicious" isAnimationActive={false} />
                  <Line type="monotone" dataKey="unc" stroke={WARN} strokeWidth={1.5} dot={false} name="Uncertain" isAnimationActive={false} />
                  <Line type="monotone" dataKey="ben" stroke={OK} strokeWidth={1.5} dot={false} name="Benign" isAnimationActive={false} />
                </LineChart>
              </ResponsiveContainer>
            )}
          </div>
        </Panel>

        <Panel title="Recorded actions" meta="Top labels">
          <div style={{ height: 190 }}>
            {actionData.length === 0 ? (
              <div className="empty">No actions recorded yet.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={actionData} layout="vertical" margin={{ top: 4, right: 8, left: 8, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="2 3" stroke={RULE} horizontal={false} />
                  <XAxis type="number" fontSize={9} tick={{ fill: MUTED }} tickLine={false} axisLine={{ stroke: RULE }} allowDecimals={false} />
                  <YAxis dataKey="action" type="category" fontSize={8.5} tick={{ fill: MUTED }} tickLine={false} axisLine={false} width={84} />
                  <Tooltip contentStyle={TOOLTIP} />
                  <Bar dataKey="count" fill={SIGNAL} radius={[0, 1, 1, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </Panel>
      </div>

      <Panel
        title="Recent operational alerts"
        meta={`${recentIncidents.length} shown`}
        actions={<Link href="/alerts" className="link" style={{ fontSize: 11 }}>All alerts</Link>}
        flush
      >
        {recentIncidents.length === 0 ? (
          <Empty title="No operational alerts">
            Ingest an alert to populate this view. Evaluation records are deliberately excluded.
          </Empty>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Alert</th>
                <th>Type</th>
                <th>Severity</th>
                <th>Source IP</th>
                <th>Target asset</th>
                <th>Status</th>
                <th>Timestamp</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {recentIncidents.map((incident: any) => (
                <tr key={incident.id || incident.alert_id} className="data-row">
                  <td className="mono" style={{ fontSize: 10.5, color: "var(--signal)" }}>{incident.alert_id}</td>
                  <td style={{ fontSize: 11 }}>{incident.type}</td>
                  <td><Badge tone={toneForSeverity(incident.severity)}>{incident.severity}</Badge></td>
                  <td className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{incident.source_ip}</td>
                  <td style={{ fontSize: 11, color: "var(--ink-2)" }}>{incident.target_asset}</td>
                  <td><span className="badge">{incident.status}</span></td>
                  <td className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{formatTime(incident.timestamp)}</td>
                  <td style={{ textAlign: "right" }}>
                    <Link href={`/investigate/${incident.alert_id}`} className="link" style={{ fontSize: 11 }}>
                      Investigate <ArrowRight style={{ width: 10, height: 10, display: "inline" }} />
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>
    </div>
  );
}
