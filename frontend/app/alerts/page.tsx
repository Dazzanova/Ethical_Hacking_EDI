"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  RefreshCw,
  Upload,
} from "lucide-react";
import { fetchAlerts, ingestAlert } from "@/lib/api";
import { Badge, Empty, PageHeader, Panel, formatTime, toneForSeverity } from "@/components/ui";

const SAMPLE_JSON = {
  alert_id: "ALT-001",
  type: "Brute Force Attack",
  severity: "HIGH",
  source_ip: "192.168.10.45",
  target_asset: "FIN-SERVER-01",
  timestamp: "2026-08-11T10:30:00Z",
  description: "Multiple failed authentication attempts detected within 5-minute window.",
  user: "admin",
};

const SCHEMA_FIELDS = [
  { field: "alert_id", type: "string", note: "Auto-generated if not provided" },
  { field: "type", type: "string", note: "Alert category" },
  { field: "severity", type: "enum", note: "LOW | MEDIUM | HIGH | CRITICAL" },
  { field: "source_ip", type: "string", note: "Originating IP address" },
  { field: "destination_ip", type: "string", note: "Target IP (optional)" },
  { field: "target_asset", type: "string", note: "Affected asset hostname" },
  { field: "timestamp", type: "ISO8601", note: "UTC preferred" },
  { field: "description", type: "string", note: "Human-readable summary" },
  { field: "user", type: "string", note: "Associated user account" },
];

const STATUSES = ["", "INGESTED", "INVESTIGATING", "CONTAINED (SIMULATED)", "ESCALATED", "CLOSED"];
const SEVERITIES = ["", "CRITICAL", "HIGH", "MEDIUM", "LOW"];

export default function AlertsPage() {
  const router = useRouter();
  const [alerts, setAlerts] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [showIngest, setShowIngest] = useState(false);

  const [jsonText, setJsonText] = useState(JSON.stringify(SAMPLE_JSON, null, 2));
  const [ingesting, setIngesting] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [successResult, setSuccessResult] = useState<any>(null);

  const load = async (statusFilter = status, severityFilter = severity) => {
    setLoading(true);
    setLoadError("");
    try {
      const data = await fetchAlerts(statusFilter || undefined, severityFilter || undefined);
      setAlerts(data || []);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : "Failed to load alerts.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    let cancelled = false;
    fetchAlerts(status || undefined, severity || undefined)
      .then((data) => {
        if (!cancelled) {
          setAlerts(data || []);
          setLoadError("");
        }
      })
      .catch((err) => {
        if (!cancelled) setLoadError(err instanceof Error ? err.message : "Failed to load alerts.");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => { cancelled = true; };
  }, [status, severity]);

  const handleIngest = async () => {
    setErrorMsg("");
    setSuccessResult(null);
    try {
      setIngesting(true);
      const parsed = JSON.parse(jsonText);
      const res = await ingestAlert(parsed);
      setSuccessResult(res);
      await load();
    } catch (err: any) {
      setErrorMsg(err.message || "Invalid JSON payload or ingestion error.");
    } finally {
      setIngesting(false);
    }
  };

  const handleFileUpload = (e: any) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (event) => {
      if (event.target?.result) setJsonText(event.target.result as string);
    };
    reader.readAsText(file);
  };

  const handleGenerateSample = () => {
    const randomId = `ALT-${Math.floor(100 + Math.random() * 900)}`;
    setJsonText(
      JSON.stringify(
        {
          alert_id: randomId,
          type: "Suspicious PowerShell Execution",
          severity: "HIGH",
          source_ip: `192.168.10.${Math.floor(Math.random() * 200)}`,
          target_asset: "SEC-AUTH-DC01",
          timestamp: new Date().toISOString(),
          description: "Base64 encoded script execution detected by EDR telemetry.",
          user: "sysadmin_svc",
        },
        null,
        2,
      ),
    );
  };

  const openAlerts = alerts.filter((alert) => ["INGESTED", "INVESTIGATING"].includes(alert.status)).length;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 1240 }}>
      <PageHeader
        eyebrow="Operate"
        title="Alerts"
        subtitle="The operational alert queue and the raw ingestion path. Ingested payloads are normalized into the standard schema before investigation."
        actions={
          <>
            <button className="btn" onClick={() => load()} disabled={loading}>
              <RefreshCw style={{ width: 11, height: 11 }} /> Refresh
            </button>
            <button className="btn btn-primary" onClick={() => setShowIngest((value) => !value)}>
              {showIngest ? <ChevronUp style={{ width: 11, height: 11 }} /> : <ChevronDown style={{ width: 11, height: 11 }} />}
              {showIngest ? "Hide ingestion" : "Ingest alert"}
            </button>
          </>
        }
      />

      {loadError && <div role="alert" className="badge" style={{ color: "var(--danger)", borderColor: "var(--danger)" }}>Alert queue unavailable: {loadError}</div>}

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", gap: 8 }}>
        <div className="stat">
          <div className="stat-label">Matching alerts</div>
          <div className="stat-value mono">{loading ? "—" : alerts.length}</div>
        </div>
        <div className="stat">
          <div className="stat-label">Awaiting work</div>
          <div className="stat-value mono" style={{ color: "var(--signal)" }}>{loading ? "—" : openAlerts}</div>
        </div>
        <div className="stat">
          <div className="stat-label">Filters</div>
          <div style={{ marginTop: 5, display: "flex", gap: 4, flexWrap: "wrap" }}>
            <span className="badge">{status || "all status"}</span>
            <span className="badge">{severity || "all severity"}</span>
          </div>
        </div>
      </div>

      {showIngest && (
        <Panel
          title="Raw alert ingestion"
          meta="JSON payload"
          actions={
            <div className="toolbar">
              <button className="btn btn-sm" onClick={handleGenerateSample}>
                <RefreshCw style={{ width: 10, height: 10 }} /> Sample
              </button>
              <label className="btn btn-sm" style={{ cursor: "pointer" }}>
                <Upload style={{ width: 10, height: 10 }} /> Upload
                <input type="file" accept=".json" onChange={handleFileUpload} style={{ display: "none" }} />
              </label>
            </div>
          }
        >
          <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) 290px", gap: 12 }}>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <textarea
                value={jsonText}
                onChange={(event) => setJsonText(event.target.value)}
                rows={13}
                className="field"
                placeholder="Paste raw SOC alert JSON here…"
              />
              {errorMsg && (
                <div
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    gap: 6,
                    padding: "7px 9px",
                    background: "var(--danger-soft)",
                    border: "1px solid #d9b3ad",
                    borderRadius: 2,
                    color: "var(--danger)",
                    fontSize: 11,
                  }}
                >
                  <AlertCircle style={{ width: 12, height: 12, marginTop: 2, flexShrink: 0 }} />
                  {errorMsg}
                </div>
              )}

              <div className="toolbar">
                <button className="btn btn-primary" onClick={handleIngest} disabled={ingesting}>
                  {ingesting ? "Normalizing…" : "Normalize & ingest"}
                </button>
                {successResult && (
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11, color: "var(--ok)" }}>
                    <CheckCircle2 style={{ width: 12, height: 12 }} />
                    <span className="mono">{successResult.alert_id}</span> · {successResult.status}
                  </span>
                )}
              </div>

              {successResult && (
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 10,
                    padding: "8px 10px",
                    background: "var(--ok-soft)",
                    border: "1px solid #b3cdbd",
                    borderRadius: 2,
                    flexWrap: "wrap",
                  }}
                >
                  <span style={{ fontSize: 11, color: "var(--ok)" }}>Alert registered and ready for investigation.</span>
                  <button className="btn btn-sm" onClick={() => router.push(`/investigate/${successResult.alert_id}`)}>
                    Start investigation <ArrowRight style={{ width: 10, height: 10 }} />
                  </button>
                </div>
              )}
            </div>

            <div style={{ border: "1px solid var(--rule)", borderRadius: 2, overflow: "hidden" }}>
              <div className="panel-head" style={{ minHeight: 30 }}>
                <span className="panel-title">Normalization schema</span>
              </div>
              <table className="data-table">
                <tbody>
                  {SCHEMA_FIELDS.map((field) => (
                    <tr key={field.field}>
                      <td className="mono" style={{ fontSize: 10, color: "var(--signal)", whiteSpace: "nowrap" }}>{field.field}</td>
                      <td className="mono" style={{ fontSize: 9, color: "var(--muted)", whiteSpace: "nowrap" }}>{field.type}</td>
                      <td style={{ fontSize: 9.5, color: "var(--muted)", lineHeight: 1.4 }}>{field.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </Panel>
      )}

      <Panel
        title="Alert queue"
        meta={`${loading ? "loading" : alerts.length} records`}
        actions={
          <div className="toolbar">
            <select className="field" value={status} onChange={(event) => { setLoading(true); setStatus(event.target.value); }} style={{ width: "auto" }}>
              {STATUSES.map((item) => (
                <option key={item || "all"} value={item}>{item || "All statuses"}</option>
              ))}
            </select>
            <select className="field" value={severity} onChange={(event) => { setLoading(true); setSeverity(event.target.value); }} style={{ width: "auto" }}>
              {SEVERITIES.map((item) => (
                <option key={item || "all"} value={item}>{item || "All severities"}</option>
              ))}
            </select>
          </div>
        }
        flush
      >
        {loading ? (
          <div className="empty">Loading alerts…</div>
        ) : alerts.length === 0 ? (
          <Empty title="No alerts match these filters">
            Clear the filters or ingest a raw payload above.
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
                <th>User</th>
                <th>Status</th>
                <th>Timestamp</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {alerts.map((alert) => (
                <tr key={alert.alert_id} className="data-row">
                  <td className="mono" style={{ fontSize: 10.5, color: "var(--signal)" }}>{alert.alert_id}</td>
                  <td style={{ fontSize: 11 }}>{alert.type}</td>
                  <td><Badge tone={toneForSeverity(alert.severity)}>{alert.severity}</Badge></td>
                  <td className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{alert.source_ip}</td>
                  <td style={{ fontSize: 11 }}>{alert.target_asset}</td>
                  <td style={{ fontSize: 10.5, color: "var(--muted)" }}>{alert.user || "—"}</td>
                  <td><span className="badge">{alert.status}</span></td>
                  <td className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{formatTime(alert.timestamp)}</td>
                  <td style={{ textAlign: "right" }}>
                    <button className="btn btn-sm" onClick={() => router.push(`/investigate/${alert.alert_id}`)}>
                      Investigate <ArrowRight style={{ width: 10, height: 10 }} />
                    </button>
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
