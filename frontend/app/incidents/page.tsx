"use client";

import { useCallback, useEffect, useState } from "react";
import { Layers, RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import {
  approveContainmentCandidate,
  executeIncidentAction,
  fetchActionAdapters,
  fetchContainmentCandidates,
  fetchIncidentDetail,
  fetchIncidents,
  rejectContainmentCandidate,
  simulateIncidentAction,
} from "@/lib/api";
import { Badge, Empty, PageHeader, Panel, formatTime, toneForSeverity } from "@/components/ui";
import { useOperator } from "@/components/SessionGate";

interface Incident {
  incident_id: string;
  title: string;
  entity_key: string;
  severity: string;
  status: string;
  first_seen: string;
  last_seen: string;
  alert_count: number;
}

interface IncidentDetail extends Incident {
  alert_ids: string[];
}

interface ActionResult {
  execution_id: string;
  action: string;
  status: string;
  blast_radius: string;
  reversible: boolean;
  reason: string;
  authorized: boolean;
  duplicate: boolean;
  target?: string;
  adapter?: string;
  adapter_reference?: string;
  error?: string;
}

interface AdapterInfo {
  configured: string;
  real_actions_enabled: boolean;
  webhook_configured: boolean;
}

interface ContainmentCandidate {
  candidate_id: string;
  alert_id: string;
  status: string;
  confidence: number;
  asset_criticality: number;
  techniques: string[];
  reason: string;
  alert_type?: string;
  severity?: string;
  source_ip?: string;
  target_asset?: string;
  user?: string;
  initiator_id?: string | null;
}

const ACTIONS = ["MONITOR", "ESCALATE", "BLOCK_IP", "ISOLATE_HOST", "DISABLE_USER"];

export default function IncidentsPage() {
  const operator = useOperator();
  const canApprove = operator?.role === "tier2" || operator?.role === "admin";
  const canExecute = operator?.role === "admin";
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selected, setSelected] = useState<IncidentDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState("");
  const [action, setAction] = useState("ISOLATE_HOST");
  const [results, setResults] = useState<Record<string, ActionResult>>({});
  const [adapterInfo, setAdapterInfo] = useState<AdapterInfo | null>(null);
  const [candidates, setCandidates] = useState<ContainmentCandidate[]>([]);
  const [candidateBusy, setCandidateBusy] = useState<string | null>(null);

  const loadCandidates = useCallback(async () => {
    try {
      const data = await fetchContainmentCandidates();
      setCandidates(data || []);
    } catch (err) {
      console.error("Failed to load containment candidates:", err);
    }
  }, []);

  const load = useCallback(async () => {
    try {
      const data = await fetchIncidents();
      setIncidents(data || []);
    } catch (err) {
      console.error("Failed to load incidents:", err);
    } finally {
      setLoading(false);
    }
    await loadCandidates();
  }, [loadCandidates]);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const data = await fetchIncidents();
        if (!cancelled) setIncidents(data || []);
        const candidateData = await fetchContainmentCandidates();
        if (!cancelled) setCandidates(candidateData || []);
      } catch (err) {
        console.error("Failed to load incidents:", err);
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const data = await fetchActionAdapters();
        if (!cancelled) setAdapterInfo(data);
      } catch (err) {
        console.error("Failed to load adapter status:", err);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const openIncident = async (incidentId: string) => {
    try {
      const detail = await fetchIncidentDetail(incidentId);
      setSelected(detail);
      setResults({});
      setMessage("");
    } catch (err) {
      setMessage(`Failed to load incident: ${err instanceof Error ? err.message : "unknown error"}`);
    }
  };

  const simulate = async (alertId: string) => {
    try {
      const result = await simulateIncidentAction(alertId, {
        action,
        idempotency_key: `sim-${alertId}-${action}`,
      });
      setResults((prev) => ({ ...prev, [alertId]: result }));
      setMessage(
        result.duplicate
          ? "Replayed an existing simulation (idempotency key reused)."
          : `${result.action} ${result.status.toLowerCase()} · ${result.blast_radius} blast radius.`,
      );
      await load();
    } catch (err) {
      setMessage(`Simulation failed: ${err instanceof Error ? err.message : "unknown error"}`);
    }
  };

  const execute = async (alertId: string) => {
    try {
      const result = await executeIncidentAction(alertId, {
        action,
        idempotency_key: `exec-${alertId}-${action}`,
      });
      setResults((prev) => ({ ...prev, [alertId]: result }));
      setMessage(
        result.duplicate
          ? "Replayed an existing execution (idempotency key reused)."
          : `${result.action} ${result.status.toLowerCase()} via ${result.adapter || "adapter"}${result.adapter_reference ? ` · ${result.adapter_reference}` : ""}.`,
      );
      await load();
    } catch (err) {
      setMessage(`Execution failed: ${err instanceof Error ? err.message : "unknown error"}`);
    }
  };

  const approveCandidate = async (candidateId: string) => {
    setCandidateBusy(candidateId);
    try {
      const result = await approveContainmentCandidate(candidateId);
      setMessage(
        result?.duplicate
          ? "Replayed an existing candidate approval."
          : `Candidate approved · ${result?.action?.status?.toLowerCase() || "simulated"} via ${result?.action?.mode || "SIMULATE"}.`,
      );
      await load();
    } catch (err) {
      setMessage(`Approval failed: ${err instanceof Error ? err.message : "unknown error"}`);
    } finally {
      setCandidateBusy(null);
    }
  };

  const rejectCandidate = async (candidateId: string) => {
    setCandidateBusy(candidateId);
    try {
      await rejectContainmentCandidate(candidateId, {
        note: "Rejected from the incidents queue",
      });
      setMessage("Candidate rejected. No action was executed.");
      await load();
    } catch (err) {
      setMessage(`Rejection failed: ${err instanceof Error ? err.message : "unknown error"}`);
    } finally {
      setCandidateBusy(null);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 1240 }}>
      <PageHeader
        eyebrow="Operate"
        title="Incidents"
        subtitle="Alerts sharing an entity inside the correlation window are grouped here. Actions remain gated by confidence, asset criticality, and approval. Simulation is the default path."
        actions={
          <button className="btn" onClick={load}>
            <RefreshCw style={{ width: 11, height: 11 }} /> Refresh
          </button>
        }
      />

      {message && (
        <div style={{ padding: "7px 10px", background: "var(--surface-2)", border: "1px solid var(--rule)", borderRadius: 2, fontSize: 11, color: "var(--ink-2)" }}>
          {message}
        </div>
      )}

      {adapterInfo && (
        <div style={{ display: "flex", gap: 12, flexWrap: "wrap", alignItems: "center", fontSize: 10.5, color: "var(--muted)" }}>
          <span>Adapter <span className="mono" style={{ color: "var(--ink-2)" }}>{adapterInfo.configured}</span></span>
          <span>Real actions <span className={`badge badge-${adapterInfo.real_actions_enabled ? "ok" : "warn"}`}>{adapterInfo.real_actions_enabled ? "ENABLED" : "disabled"}</span></span>
          <span>Webhook <span className={`badge badge-${adapterInfo.webhook_configured ? "ok" : "neutral"}`}>{adapterInfo.webhook_configured ? "configured" : "not configured"}</span></span>
        </div>
      )}

      <Panel
        title="Containment candidates"
        meta={candidates.length ? `${candidates.length} pending` : "none pending"}
        flush
      >
        {candidates.length === 0 ? (
          <Empty title="No candidates awaiting approval">
            A candidate is created only for an uncertain alert carrying a reviewed severe technique. Approval is an audited override; rejection never executes an action.
          </Empty>
        ) : (
          <div>
            {candidates.map((candidate) => (
              <div
                key={candidate.candidate_id}
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 12,
                  flexWrap: "wrap",
                  padding: "9px 12px",
                  borderBottom: "1px solid var(--surface-2)",
                }}
              >
                <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                    <ShieldAlert style={{ width: 12, height: 12, color: "var(--warn)" }} />
                    <span className="mono" style={{ fontSize: 10.5, color: "var(--signal)", fontWeight: 600 }}>{candidate.candidate_id}</span>
                    <span className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{candidate.alert_id}</span>
                    <Badge tone={toneForSeverity(candidate.severity)}>{candidate.severity || "—"}</Badge>
                  </div>
                  <div style={{ fontSize: 10.5, color: "var(--ink-2)" }}>
                    {candidate.target_asset || "unknown asset"} · {candidate.user || "unknown user"} · confidence{" "}
                    <span className="mono">{(candidate.confidence ?? 0).toFixed(2)}</span> · criticality{" "}
                    <span className="mono">{(candidate.asset_criticality ?? 0).toFixed(2)}</span>
                  </div>
                  <div className="mono" style={{ fontSize: 9.5, color: "var(--muted)" }}>
                    techniques: {(candidate.techniques || []).join(", ") || "—"}
                  </div>
                </div>
                <div className="toolbar">
                  {canApprove && candidate.initiator_id !== operator?.id ? (
                    <>
                      <button
                        className="btn btn-primary btn-sm"
                        disabled={candidateBusy === candidate.candidate_id}
                        onClick={() => approveCandidate(candidate.candidate_id)}
                      >
                        Approve
                      </button>
                      <button
                        className="btn btn-danger btn-sm"
                        disabled={candidateBusy === candidate.candidate_id}
                        onClick={() => rejectCandidate(candidate.candidate_id)}
                      >
                        Reject
                      </button>
                    </>
                  ) : (
                    <span style={{ fontSize: 10, color: "var(--muted)" }}>
                      {candidate.initiator_id === operator?.id ? "Independent operator required" : "Tier-2 approval required"}
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) 360px", gap: 12, alignItems: "start" }}>
        <Panel title="Correlated incidents" meta={`${incidents.length} total`} flush>
          {loading ? (
            <div className="empty">Loading incidents…</div>
          ) : incidents.length === 0 ? (
            <Empty title="No incidents correlated yet">
              Ingest alerts that share an entity to populate this queue.
            </Empty>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Incident</th>
                  <th>Entity</th>
                  <th>Severity</th>
                  <th>Alerts</th>
                  <th>Status</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((incident) => (
                  <tr
                    key={incident.incident_id}
                    onClick={() => openIncident(incident.incident_id)}
                    className="data-row"
                    style={{
                      cursor: "pointer",
                      background: selected?.incident_id === incident.incident_id ? "var(--signal-soft)" : undefined,
                    }}
                  >
                    <td className="mono" style={{ fontSize: 10.5, color: "var(--signal)" }}>{incident.incident_id}</td>
                    <td style={{ fontSize: 11 }}>{incident.entity_key}</td>
                    <td><Badge tone={toneForSeverity(incident.severity)}>{incident.severity}</Badge></td>
                    <td className="mono" style={{ fontSize: 11 }}>{incident.alert_count}</td>
                    <td><span className="badge">{incident.status}</span></td>
                    <td className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{formatTime(incident.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>

        <Panel
          title={selected ? "Incident detail" : "Select an incident"}
          actions={
            selected ? (
              <button className="btn btn-sm" onClick={() => openIncident(selected.incident_id)}>
                <RefreshCw style={{ width: 10, height: 10 }} />
              </button>
            ) : undefined
          }
        >
          {!selected ? (
            <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 11, color: "var(--muted)" }}>
              <Layers style={{ width: 12, height: 12 }} />
              Choose a row to inspect alerts and simulate a gated action.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div>
                <div style={{ fontSize: 12.5, fontWeight: 600 }}>{selected.title}</div>
                <div className="mono" style={{ fontSize: 10, color: "var(--muted)", marginTop: 2 }}>{selected.incident_id} · {selected.entity_key}</div>
              </div>

              <div>
                <label className="eyebrow" style={{ display: "block", marginBottom: 4 }}>Action</label>
                <select className="field" value={action} onChange={(event) => setAction(event.target.value)}>
                  {ACTIONS.map((option) => (
                    <option key={option} value={option}>{option}</option>
                  ))}
                </select>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                {selected.alert_ids.map((alertId) => {
                  const result = results[alertId];
                  return (
                    <div key={alertId} style={{ border: "1px solid var(--rule)", borderRadius: 2, padding: "7px 8px" }}>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                        <span className="mono" style={{ fontSize: 10.5, color: "var(--signal)" }}>{alertId}</span>
                        <div className="toolbar">
                          <button className="btn btn-sm" onClick={() => simulate(alertId)}>Simulate</button>
                          {canExecute && adapterInfo?.real_actions_enabled && (
                            <button className="btn btn-danger btn-sm" onClick={() => execute(alertId)}>Execute</button>
                          )}
                        </div>
                      </div>
                      {result && (
                        <div
                          style={{
                            marginTop: 5,
                            fontSize: 10,
                            lineHeight: 1.5,
                            color: result.authorized ? "var(--ok)" : "var(--danger)",
                            display: "flex",
                            alignItems: "flex-start",
                            gap: 4,
                          }}
                        >
                          {result.authorized ? <ShieldCheck style={{ width: 11, height: 11, marginTop: 1 }} /> : <ShieldAlert style={{ width: 11, height: 11, marginTop: 1 }} />}
                          <span>
                            {result.status} · {result.blast_radius} blast radius · {result.reversible ? "reversible" : "irreversible"}
                            {result.target ? ` · target ${result.target}` : ""}
                            {result.adapter ? ` · ${result.adapter}` : ""}
                            {result.adapter_reference ? ` · ${result.adapter_reference}` : ""}
                            {result.error ? ` · ${result.error}` : ""}
                            {result.reason ? ` · ${result.reason}` : ""}
                          </span>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>

              <div style={{ fontSize: 10, color: "var(--muted)", lineHeight: 1.5, borderTop: "1px solid var(--rule)", paddingTop: 8 }}>
                Simulation never changes infrastructure. Real execution additionally requires an admin actor and the real-actions environment flag.
              </div>
            </div>
          )}
        </Panel>
      </div>
    </div>
  );
}
