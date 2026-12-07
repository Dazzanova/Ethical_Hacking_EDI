"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import {
  ArrowRight,
  ShieldAlert,
  ShieldCheck,
  Activity,
  Inbox,
  Lock,
  RefreshCw,
} from "lucide-react";
import {
  fetchAlerts,
  fetchContainmentCandidates,
  fetchIncidents,
  fetchMetrics,
  verifyAuditChain,
} from "@/lib/api";
import {
  Badge,
  Empty,
  PageHeader,
  Panel,
  Stat,
  formatTime,
  toneForSeverity,
} from "@/components/ui";

export default function TriagePage() {
  const [metrics, setMetrics] = useState<any>(null);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [incidents, setIncidents] = useState<any[]>([]);
  const [candidates, setCandidates] = useState<any[]>([]);
  const [audit, setAudit] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [queueErrors, setQueueErrors] = useState<Record<string, boolean>>({});
  const [refreshing, setRefreshing] = useState(false);

  const load = async () => {
    const results = await Promise.allSettled([
      fetchMetrics(),
      fetchAlerts(),
      fetchIncidents(),
      fetchContainmentCandidates(),
      verifyAuditChain(),
    ]);

    const [metricsRes, alertsRes, incidentsRes, candidatesRes, auditRes] = results;
    if (metricsRes.status === "fulfilled") setMetrics(metricsRes.value);
    if (alertsRes.status === "fulfilled") setAlerts(alertsRes.value || []);
    if (incidentsRes.status === "fulfilled") setIncidents(incidentsRes.value || []);
    if (candidatesRes.status === "fulfilled") setCandidates(candidatesRes.value || []);
    if (auditRes.status === "fulfilled") setAudit(auditRes.value);

    const names = ["metrics", "alerts", "incidents", "candidates", "audit"];
    const failed = results.filter((result) => result.status === "rejected").length;
    setQueueErrors(Object.fromEntries(results.map((result, index) => [names[index], result.status === "rejected"])));
    setError(failed === results.length
      ? "The backend is unreachable. Start the API and refresh."
      : failed > 0
        ? "Some incident feeds could not be verified. Affected queues are marked unavailable."
        : "");
    setLoading(false);
    setRefreshing(false);
  };

  useEffect(() => {
    let cancelled = false;
    Promise.allSettled([
      fetchMetrics(),
      fetchAlerts(),
      fetchIncidents(),
      fetchContainmentCandidates(),
      verifyAuditChain(),
    ]).then((results) => {
      if (cancelled) return;
      const [metricsRes, alertsRes, incidentsRes, candidatesRes, auditRes] = results;
      if (metricsRes.status === "fulfilled") setMetrics(metricsRes.value);
      if (alertsRes.status === "fulfilled") setAlerts(alertsRes.value || []);
      if (incidentsRes.status === "fulfilled") setIncidents(incidentsRes.value || []);
      if (candidatesRes.status === "fulfilled") setCandidates(candidatesRes.value || []);
      if (auditRes.status === "fulfilled") setAudit(auditRes.value);
      const names = ["metrics", "alerts", "incidents", "candidates", "audit"];
      const failed = results.filter((result) => result.status === "rejected").length;
      setQueueErrors(Object.fromEntries(results.map((result, index) => [names[index], result.status === "rejected"])));
      setError(failed === results.length
        ? "The backend is unreachable. Start the API and refresh."
        : failed > 0
          ? "Some incident feeds could not be verified. Affected queues are marked unavailable."
          : "");
      setLoading(false);
    });
    return () => { cancelled = true; };
  }, []);

  const openAlerts = alerts.filter((alert) => ["INGESTED", "INVESTIGATING"].includes(alert.status));
  const stats = metrics?.statistics || {};
  const auditOk = audit?.verified === true;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 1240 }}>
      <PageHeader
        eyebrow="Operate"
        title="Triage"
        subtitle="What needs a human now: alerts awaiting investigation, open incidents, and containment candidates that require named approval. Counts exclude evaluation-generated records."
        actions={
          <>
            <button className="btn" onClick={() => { setRefreshing(true); void load(); }} disabled={refreshing}>
              <RefreshCw style={{ width: 11, height: 11, animation: refreshing ? "spin 0.6s linear infinite" : "none" }} />
              Refresh
            </button>
            <Link href="/alerts" className="btn btn-primary">
              <ShieldAlert style={{ width: 11, height: 11 }} />
              Ingest alert
            </Link>
          </>
        }
      />

      {error && (
        <div
          style={{
            padding: "8px 11px",
            background: "var(--danger-soft)",
            border: "1px solid #d9b3ad",
            borderRadius: 2,
            color: "var(--danger)",
            fontSize: 11.5,
          }}
        >
          {error}
        </div>
      )}

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: 8 }}>
        <Stat label="Alerts awaiting work" value={loading ? "—" : openAlerts.length} note={`${alerts.length} total operational alerts`} tone={openAlerts.length ? "info" : "neutral"} />
        <Stat label="Open incidents" value={loading ? "—" : incidents.length} note="Correlated entities" />
        <Stat label="Awaiting approval" value={loading ? "—" : candidates.length} note="Containment candidates" tone={candidates.length ? "warn" : "neutral"} />
        <Stat label="Decisions recorded" value={loading ? "—" : (stats.malicious_incidents || 0) + (stats.uncertain_incidents || 0) + (stats.benign_incidents || 0)} note={`Avg confidence ${(stats.average_confidence ?? 0).toFixed(2)}`} />
        <Stat label="Audit chain" value={audit ? (auditOk ? "OK" : "FAIL") : "—"} note={audit ? `${audit.total_records ?? 0} blocks checked` : "Verification unavailable"} tone={audit ? (auditOk ? "ok" : "danger") : "neutral"} />
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1.55fr) minmax(280px, 1fr)", gap: 12, alignItems: "start" }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <Panel
            title="Containment candidates"
            meta="UNCERTAIN + reviewed severe technique"
            actions={<Link href="/incidents" className="link" style={{ fontSize: 11 }}>Review queue</Link>}
            flush
          >
            {loading ? (
              <div className="empty">Loading candidate queue…</div>
            ) : queueErrors.candidates ? (
              <Empty title="Candidate queue unavailable">Could not verify this queue. Refresh or check API connectivity.</Empty>
            ) : candidates.length === 0 ? (
              <Empty title="No pending candidates">
                Nothing in the uncertain band currently carries a reviewed severe technique.
              </Empty>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Candidate</th>
                    <th>Asset</th>
                    <th>Techniques</th>
                    <th>Conf.</th>
                    <th>Severity</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {candidates.slice(0, 6).map((candidate) => (
                    <tr key={candidate.candidate_id} className="data-row">
                      <td>
                        <div className="mono" style={{ fontSize: 10.5, color: "var(--signal)", fontWeight: 600 }}>
                          {candidate.candidate_id}
                        </div>
                        <div className="mono" style={{ fontSize: 9.5, color: "var(--muted)" }}>{candidate.alert_id}</div>
                      </td>
                      <td style={{ fontSize: 11 }}>
                        <div>{candidate.target_asset || "—"}</div>
                        <div style={{ color: "var(--muted)", fontSize: 10 }}>{candidate.user || "unknown user"}</div>
                      </td>
                      <td className="mono" style={{ fontSize: 10, color: "var(--ink-2)" }}>
                        {(candidate.techniques || []).join(", ") || "—"}
                      </td>
                      <td className="mono" style={{ fontSize: 11 }}>{(candidate.confidence ?? 0).toFixed(2)}</td>
                      <td>
                        <Badge tone={toneForSeverity(candidate.severity)}>{candidate.severity || "—"}</Badge>
                      </td>
                      <td style={{ textAlign: "right" }}>
                        <Link href="/incidents" className="btn btn-sm" style={{ textDecoration: "none" }}>
                          Review
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Panel>

          <Panel title="Open incidents" meta={`${incidents.length} correlated`} flush>
            {loading ? (
              <div className="empty">Loading incidents…</div>
            ) : queueErrors.incidents ? (
              <Empty title="Incident feed unavailable">Could not verify this feed. Refresh or check API connectivity.</Empty>
            ) : incidents.length === 0 ? (
              <Empty title="No correlated incidents">
                Alerts that share an entity inside the correlation window will appear here.
              </Empty>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Incident</th>
                    <th>Entity</th>
                    <th>Severity</th>
                    <th>Alerts</th>
                    <th>Last seen</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {incidents.slice(0, 8).map((incident) => (
                    <tr key={incident.incident_id} className="data-row">
                      <td className="mono" style={{ fontSize: 10.5, color: "var(--signal)" }}>{incident.incident_id}</td>
                      <td style={{ fontSize: 11 }}>{incident.entity_key}</td>
                      <td><Badge tone={toneForSeverity(incident.severity)}>{incident.severity}</Badge></td>
                      <td className="mono" style={{ fontSize: 11 }}>{incident.alert_count}</td>
                      <td className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{formatTime(incident.last_seen)}</td>
                      <td style={{ textAlign: "right" }}>
                        <Link href="/incidents" className="link" style={{ fontSize: 11 }}>
                          Open
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Panel>

          <Panel title="Alerts awaiting investigation" meta={`${openAlerts.length} open`} flush>
            {loading ? (
              <div className="empty">Loading alerts…</div>
            ) : queueErrors.alerts ? (
              <Empty title="Alert queue unavailable">Could not verify this queue. Refresh or check API connectivity.</Empty>
            ) : openAlerts.length === 0 ? (
              <Empty title="Queue is clear">
                No ingested or investigating alerts remain.
              </Empty>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Alert</th>
                    <th>Type</th>
                    <th>Severity</th>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Received</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {openAlerts.slice(0, 10).map((alert) => (
                    <tr key={alert.alert_id} className="data-row">
                      <td className="mono" style={{ fontSize: 10.5 }}>{alert.alert_id}</td>
                      <td style={{ fontSize: 11 }}>{alert.type}</td>
                      <td><Badge tone={toneForSeverity(alert.severity)}>{alert.severity}</Badge></td>
                      <td className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{alert.target_asset}</td>
                      <td><span className="badge">{alert.status}</span></td>
                      <td className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{formatTime(alert.timestamp)}</td>
                      <td style={{ textAlign: "right" }}>
                        <Link href={`/investigate/${alert.alert_id}`} className="btn btn-sm" style={{ textDecoration: "none" }}>
                          Investigate <ArrowRight style={{ width: 10, height: 10 }} />
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Panel>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <Panel title="System posture">
            <div style={{ display: "flex", flexDirection: "column", gap: 9 }}>
              <Posture
                icon={ShieldCheck}
                label="Audit chain"
                value={audit ? (auditOk ? "Verified" : "Integrity failure") : "Not checked"}
                tone={audit ? (auditOk ? "ok" : "danger") : "neutral"}
              />
              <Posture
                icon={Lock}
                label="Action mode"
                value="Simulation default"
                tone="warn"
                note="Real execution requires an admin actor and CAIRA_ALLOW_REAL_ACTIONS=true."
              />
              <Posture
                icon={Inbox}
                label="Evaluation isolation"
                value="Operational views only"
                tone="ok"
                note="Evaluation-generated alerts, evidence, and candidates are excluded from this queue."
              />
              <Posture
                icon={Activity}
                label="Evidence trust"
                value="Verified 1.0 · Corroborated 0.6 · Untrusted 0.2"
                tone="info"
              />
            </div>
          </Panel>

          <Panel title="Method">
            <p style={{ fontSize: 11.5, color: "var(--muted)", lineHeight: 1.65 }}>
              CAIRA gates containment on the confidence band produced by weighted evidence, not on
              model fluency. The rule baseline shown in the evaluation is a synthetic strawman, and
              the authored fixtures are not external validity.
            </p>
            <div style={{ marginTop: 9 }}>
              <Link href="/method" className="link" style={{ fontSize: 11.5 }}>
                Read the method, evidence, and limits <ArrowRight style={{ width: 10, height: 10, display: "inline" }} />
              </Link>
            </div>
          </Panel>

          <Panel title="Shortcuts">
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {[
                { href: "/alerts", label: "Ingest a raw alert" },
                { href: "/tier2", label: "Resolve Tier-2 escalations" },
                { href: "/evidence", label: "Inspect evidence lineage" },
                { href: "/audit", label: "Verify the audit chain" },
              ].map((item) => (
                <Link key={item.href} href={item.href} className="link" style={{ fontSize: 11.5 }}>
                  {item.label}
                </Link>
              ))}
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}

function Posture({
  icon: Icon,
  label,
  value,
  tone,
  note,
}: {
  icon: any;
  label: string;
  value: string;
  tone: "ok" | "warn" | "danger" | "info" | "neutral";
  note?: string;
}) {
  return (
    <div style={{ display: "flex", alignItems: "flex-start", gap: 8 }}>
      <Icon style={{ width: 13, height: 13, color: "var(--muted)", marginTop: 2, flexShrink: 0 }} />
      <div style={{ minWidth: 0 }}>
        <div style={{ fontSize: 10, color: "var(--muted)" }}>{label}</div>
        <div style={{ marginTop: 2 }}>
          <span className={`badge badge-${tone}`}>{value}</span>
        </div>
        {note && <div style={{ fontSize: 9.5, color: "var(--muted)", marginTop: 3, lineHeight: 1.45 }}>{note}</div>}
      </div>
    </div>
  );
}
