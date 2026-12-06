"use client";

import { useCallback, useEffect, useState } from "react";
import { Layers, ShieldCheck, ShieldAlert, RefreshCw } from "lucide-react";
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
}

const SEVERITY_COLOR: Record<string, string> = {
  CRITICAL: "#f87171",
  HIGH: "#fb923c",
  MEDIUM: "#fbbf24",
  LOW: "#34d399",
};

export default function IncidentsPage() {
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
    <div style={{ maxWidth: 1100, display: "flex", flexDirection: "column", gap: 20 }}>
      <div style={{ paddingBottom: 16, borderBottom: "1px solid var(--border-subtle)" }}>
        <h1 style={{ fontSize: 15, fontWeight: 600, color: "var(--text-primary)", margin: 0 }}>
          Correlated Incidents
        </h1>
        <p style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 4 }}>
          Alerts sharing an entity inside the correlation window are grouped into one incident. Actions are gated by confidence, asset criticality, and approval.
        </p>
      </div>

      {message && (
        <div style={{ fontSize: 11, color: "var(--text-secondary)", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 4, padding: "8px 12px" }}>
          {message}
        </div>
      )}

      {adapterInfo && (
        <div style={{ fontSize: 10, color: "var(--text-muted)", display: "flex", gap: 14, flexWrap: "wrap" }}>
          <span>Adapter: <strong style={{ color: "var(--text-secondary)" }}>{adapterInfo.configured}</strong></span>
          <span>Real actions: <strong style={{ color: adapterInfo.real_actions_enabled ? "#34d399" : "#fbbf24" }}>{adapterInfo.real_actions_enabled ? "ENABLED" : "disabled"}</strong></span>
          <span>Webhook: <strong style={{ color: adapterInfo.webhook_configured ? "#34d399" : "var(--text-muted)" }}>{adapterInfo.webhook_configured ? "configured" : "not configured"}</strong></span>
        </div>
      )}

      {candidates.length > 0 && (
        <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 5, padding: "12px 16px", display: "flex", flexDirection: "column", gap: 10 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
            <ShieldAlert style={{ width: 13, height: 13, color: "#fbbf24" }} />
            <strong style={{ fontSize: 12, color: "var(--text-primary)" }}>Containment Candidates</strong>
            <span style={{ fontSize: 10, color: "var(--text-muted)" }}>
              Severe technique in the uncertain band. Approval is an audited override; simulation is the default.
            </span>
          </div>
          {candidates.map((candidate) => (
            <div key={candidate.candidate_id} style={{ border: "1px solid var(--border-subtle)", borderRadius: 4, padding: "8px 10px", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
              <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                <span style={{ fontSize: 11, fontFamily: "monospace", color: "var(--accent-blue)" }}>
                  {candidate.candidate_id} · {candidate.alert_id}
                </span>
                <span style={{ fontSize: 10, color: "var(--text-secondary)" }}>
                  {candidate.target_asset || "unknown asset"} · {candidate.user || "unknown user"} · confidence {candidate.confidence.toFixed(2)} · criticality {candidate.asset_criticality.toFixed(2)}
                </span>
                <span style={{ fontSize: 10, color: "var(--text-muted)" }}>
                  {candidate.techniques.join(", ")}
                </span>
              </div>
              <div style={{ display: "flex", gap: 6 }}>
                <button
                  className="btn-primary"
                  style={{ fontSize: 10 }}
                  disabled={candidateBusy === candidate.candidate_id}
                  onClick={() => approveCandidate(candidate.candidate_id)}
                >
                  Approve
                </button>
                <button
                  className="btn-secondary"
                  style={{ fontSize: 10 }}
                  disabled={candidateBusy === candidate.candidate_id}
                  onClick={() => rejectCandidate(candidate.candidate_id)}
                >
                  Reject
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) 380px", gap: 16 }}>
        <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 5, overflow: "hidden" }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border-subtle)", background: "var(--bg-elevated)" }}>
                {["Incident", "Entity", "Severity", "Alerts", "Status"].map((heading) => (
                  <th
                    key={heading}
                    style={{
                      padding: "8px 14px",
                      textAlign: "left",
                      fontSize: 10,
                      fontWeight: 600,
                      color: "var(--text-muted)",
                      textTransform: "uppercase",
                      letterSpacing: "0.06em",
                    }}
                  >
                    {heading}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {loading && (
                <tr>
                  <td colSpan={5} style={{ padding: 20, textAlign: "center", color: "var(--text-muted)" }}>
                    Loading incidents…
                  </td>
                </tr>
              )}
              {!loading && incidents.length === 0 && (
                <tr>
                  <td colSpan={5} style={{ padding: 20, textAlign: "center", color: "var(--text-muted)" }}>
                    No incidents correlated yet.
                  </td>
                </tr>
              )}
              {incidents.map((incident) => (
                <tr
                  key={incident.incident_id}
                  onClick={() => openIncident(incident.incident_id)}
                  style={{
                    borderBottom: "1px solid var(--bg-surface)",
                    cursor: "pointer",
                    background: selected?.incident_id === incident.incident_id ? "var(--bg-elevated)" : "transparent",
                  }}
                >
                  <td style={{ padding: "9px 14px", fontFamily: "monospace", color: "var(--accent-blue)" }}>
                    {incident.incident_id}
                  </td>
                  <td style={{ padding: "9px 14px", color: "var(--text-secondary)" }}>{incident.entity_key}</td>
                  <td style={{ padding: "9px 14px", color: SEVERITY_COLOR[incident.severity] || "var(--text-muted)", fontWeight: 600 }}>
                    {incident.severity}
                  </td>
                  <td style={{ padding: "9px 14px", fontFamily: "monospace", color: "var(--text-secondary)" }}>{incident.alert_count}</td>
                  <td style={{ padding: "9px 14px", color: "var(--text-muted)" }}>{incident.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 5, padding: "14px 16px", display: "flex", flexDirection: "column", gap: 12 }}>
          {!selected && (
            <div style={{ fontSize: 11, color: "var(--text-muted)", display: "flex", alignItems: "center", gap: 6 }}>
              <Layers style={{ width: 13, height: 13 }} /> Select an incident to inspect its alerts and simulate a gated action.
            </div>
          )}
          {selected && (
            <>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                <strong style={{ fontSize: 12, color: "var(--text-primary)" }}>{selected.title}</strong>
                <button className="btn-secondary" onClick={() => openIncident(selected.incident_id)} style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                  <RefreshCw style={{ width: 11, height: 11 }} />
                </button>
              </div>
              <div style={{ fontSize: 10, color: "var(--text-muted)", fontFamily: "monospace" }}>{selected.incident_id}</div>

              <div>
                <label style={{ fontSize: 10, color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.06em" }}>Action</label>
                <select
                  value={action}
                  onChange={(event) => setAction(event.target.value)}
                  style={{
                    width: "100%",
                    marginTop: 4,
                    padding: "6px 8px",
                    fontSize: 11,
                    background: "var(--bg-elevated)",
                    border: "1px solid var(--border-subtle)",
                    borderRadius: 4,
                    color: "var(--text-primary)",
                  }}
                >
                  {["MONITOR", "ESCALATE", "BLOCK_IP", "ISOLATE_HOST", "DISABLE_USER"].map((option) => (
                    <option key={option} value={option}>
                      {option}
                    </option>
                  ))}
                </select>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {selected.alert_ids.map((alertId) => {
                  const result = results[alertId];
                  return (
                    <div key={alertId} style={{ border: "1px solid var(--border-subtle)", borderRadius: 4, padding: "8px 10px", display: "flex", flexDirection: "column", gap: 6 }}>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                        <span style={{ fontSize: 11, fontFamily: "monospace", color: "var(--accent-blue)" }}>{alertId}</span>
                        <div style={{ display: "flex", gap: 6 }}>
                          <button className="btn-primary" onClick={() => simulate(alertId)} style={{ fontSize: 10 }}>
                            Simulate
                          </button>
                          {adapterInfo?.real_actions_enabled && (
                            <button className="btn-secondary" onClick={() => execute(alertId)} style={{ fontSize: 10 }}>
                              Execute
                            </button>
                          )}
                        </div>
                      </div>
                      {result && (
                        <div style={{ fontSize: 10, color: result.authorized ? "#34d399" : "#f87171", display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
                          {result.authorized ? <ShieldCheck style={{ width: 11, height: 11 }} /> : <ShieldAlert style={{ width: 11, height: 11 }} />}
                          {result.status} · {result.blast_radius} blast radius · {result.reversible ? "reversible" : "irreversible"}
                          {result.target ? ` · target ${result.target}` : ""}
                          {result.adapter ? ` · ${result.adapter}` : ""}
                          {result.adapter_reference ? ` · ${result.adapter_reference}` : ""}
                          {result.error ? ` · ${result.error}` : ""}
                          {result.reason ? ` · ${result.reason}` : ""}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
