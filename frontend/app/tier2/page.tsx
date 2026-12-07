"use client";

import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, RefreshCw, UserCheck } from "lucide-react";
import {
  activatePolicyVersion,
  claimTier2Alert,
  fetchPolicyVersions,
  fetchTier2Queue,
  recalibratePolicy,
  resolveTier2Alert,
} from "@/lib/api";
import { Badge, Empty, PageHeader, Panel } from "@/components/ui";
import { useOperator } from "@/components/SessionGate";

interface QueueItem {
  alert_id: string;
  decision_id: number;
  confidence: number;
  classification: string;
  action: string;
  alert_type: string | null;
  severity: string | null;
  target_asset: string | null;
  status: string;
  claimed_by: string | null;
}

interface RecalibrationResult {
  samples: number;
  before: { accuracy: number; egar: number; false_positives: number };
  after: { accuracy: number; egar: number; false_positives: number };
  improvement: number;
  proposed: { uncertain_threshold: number; malicious_threshold: number };
  applied: boolean;
  reason: string;
  policy_version?: string;
}

interface PolicyVersion {
  version: string;
  uncertain_threshold: number;
  malicious_threshold: number;
  samples: number;
  before_accuracy: number;
  after_accuracy: number;
  applied: boolean;
  created_by: string;
  created_at: string | null;
}

export default function Tier2Page() {
  const operator = useOperator();
  const canReview = operator?.role === "tier2" || operator?.role === "admin";
  const [queue, setQueue] = useState<QueueItem[]>([]);
  const [selected, setSelected] = useState<QueueItem | null>(null);
  const [verdict, setVerdict] = useState("MALICIOUS");
  const [rationale, setRationale] = useState("");
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState("");
  const [recalibration, setRecalibration] = useState<RecalibrationResult | null>(null);
  const [versions, setVersions] = useState<PolicyVersion[]>([]);

  const refreshVersions = async () => {
    try {
      const data = await fetchPolicyVersions();
      setVersions(data?.versions || []);
    } catch (err) {
      console.error("Failed to load policy versions:", err);
    }
  };

  const load = async () => {
    try {
      const data = await fetchTier2Queue();
      setQueue(data || []);
    } catch (err) {
      console.error("Failed to load Tier-2 queue:", err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!canReview) return;
    let cancelled = false;
    (async () => {
      try {
        const data = await fetchTier2Queue();
        if (!cancelled) setQueue(data || []);
      } catch (err) {
        console.error("Failed to load Tier-2 queue:", err);
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [canReview]);

  useEffect(() => {
    if (!canReview) return;
    let cancelled = false;
    (async () => {
      try {
        const data = await fetchPolicyVersions();
        if (!cancelled) setVersions(data?.versions || []);
      } catch (err) {
        console.error("Failed to load policy versions:", err);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [canReview]);

  const handleClaim = async (item: QueueItem) => {
    try {
      await claimTier2Alert(item.alert_id);
      setMessage(`Claimed ${item.alert_id}.`);
      await load();
    } catch (err) {
      setMessage(`Claim failed: ${err instanceof Error ? err.message : "unknown error"}`);
    }
  };

  const handleResolve = async () => {
    if (!selected) return;
    if (!rationale.trim()) {
      setMessage("A rationale is required.");
      return;
    }
    try {
      await resolveTier2Alert(selected.alert_id, { verdict, rationale });
      setMessage(`Resolved ${selected.alert_id} as ${verdict}.`);
      setSelected(null);
      setRationale("");
      await load();
    } catch (err) {
      setMessage(`Resolve failed: ${err instanceof Error ? err.message : "unknown error"}`);
    }
  };

  const handleRecalibrate = async (apply: boolean) => {
    try {
      const result = await recalibratePolicy(apply);
      setRecalibration(result);
      setMessage(
        result.samples === 0
          ? "No resolved feedback yet."
          : `Recalibration ${apply ? "applied" : "proposed"}: accuracy ${(result.before.accuracy * 100).toFixed(0)}% → ${(result.after.accuracy * 100).toFixed(0)}%.`,
      );
      if (apply) await refreshVersions();
    } catch (err) {
      setMessage(`Recalibration failed: ${err instanceof Error ? err.message : "unknown error"}`);
    }
  };

  const handleActivateVersion = async (version: string) => {
    try {
      await activatePolicyVersion(version);
      setMessage(`Activated policy ${version}.`);
      await refreshVersions();
    } catch (err) {
      setMessage(`Activation failed: ${err instanceof Error ? err.message : "unknown error"}`);
    }
  };

  if (!canReview) {
    return (
      <div className="panel" style={{ margin: 20, padding: 20 }}>
        <div className="eyebrow">Restricted workflow</div>
        <h1 style={{ fontSize: 20 }}>Tier-2 access required</h1>
        <p style={{ color: "var(--muted)", fontSize: 12 }}>Your authenticated role does not have access to analyst verdicts or confidence-policy changes.</p>
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 1240 }}>
      <PageHeader
        eyebrow="Operate"
        title="Tier-2 queue"
        subtitle="Review escalated investigations, record verdicts, and recalibrate the confidence policy from accumulated labels. Policy changes are audited."
        actions={
          <>
            <button className="btn" onClick={() => load()}>
              <RefreshCw style={{ width: 11, height: 11 }} /> Refresh
            </button>
            <button className="btn" onClick={() => handleRecalibrate(false)}>Preview recalibration</button>
            <button className="btn btn-primary" onClick={() => handleRecalibrate(true)} disabled={!recalibration || recalibration.samples === 0}>
              Apply proposed policy
            </button>
          </>
        }
      />

      <div style={{ fontSize: 10.5, color: "var(--muted)" }}>
        Authenticated operator: <span className="mono">{operator?.name}</span> · {operator?.role}
      </div>

      {message && (
        <div style={{ padding: "7px 10px", background: "var(--surface-2)", border: "1px solid var(--rule)", borderRadius: 2, fontSize: 11, color: "var(--ink-2)" }}>
          {message}
        </div>
      )}

      {recalibration && recalibration.samples > 0 && (
        <div className="panel" style={{ padding: "9px 11px" }}>
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center", fontSize: 11 }}>
            <strong style={{ fontSize: 11 }}>Recalibration preview</strong>
            <span className="badge">{recalibration.samples} labels</span>
            <span>accuracy <span className="mono">{(recalibration.before.accuracy * 100).toFixed(0)}% → {(recalibration.after.accuracy * 100).toFixed(0)}%</span></span>
            <span>uncertain <span className="mono">{recalibration.proposed.uncertain_threshold.toFixed(2)}</span></span>
            <span>malicious <span className="mono">{recalibration.proposed.malicious_threshold.toFixed(2)}</span></span>
            {recalibration.applied && <Badge tone="ok">applied</Badge>}
          </div>
        </div>
      )}

      <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1.45fr) minmax(300px, 1fr)", gap: 12, alignItems: "start" }}>
        <Panel title="Escalation queue" meta={`${queue.length} open`} flush>
          {loading ? (
            <div className="empty">Loading queue…</div>
          ) : queue.length === 0 ? (
            <Empty title="No unresolved escalations">The Tier-2 queue is clear.</Empty>
          ) : (
            <table className="data-table">
              <thead>
                <tr>
                  <th>Alert</th>
                  <th>Type / asset</th>
                  <th>Confidence</th>
                  <th>Status</th>
                  <th>Claimed by</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {queue.map((item) => (
                  <tr key={item.alert_id} className="data-row">
                    <td className="mono" style={{ fontSize: 10.5, color: "var(--signal)" }}>{item.alert_id}</td>
                    <td style={{ fontSize: 11 }}>
                      {item.alert_type || "—"}
                      {item.target_asset ? <span style={{ color: "var(--muted)" }}> · {item.target_asset}</span> : null}
                    </td>
                    <td className="mono" style={{ fontSize: 11, color: "var(--warn)", fontWeight: 600 }}>{(item.confidence * 100).toFixed(0)}%</td>
                    <td><span className="badge">{item.status}</span></td>
                    <td style={{ fontSize: 10.5, color: "var(--muted)" }}>{item.claimed_by || "—"}</td>
                    <td style={{ textAlign: "right" }}>
                      <div className="toolbar" style={{ justifyContent: "flex-end" }}>
                        {item.status !== "CLAIMED" && (
                          <button className="btn btn-sm" onClick={() => handleClaim(item)}>
                            <UserCheck style={{ width: 10, height: 10 }} /> Claim
                          </button>
                        )}
                        <button className="btn btn-primary btn-sm" onClick={() => setSelected(item)}>Resolve</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Panel>

        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <Panel title={selected ? `Resolve ${selected.alert_id}` : "Resolve an escalation"}>
            {!selected ? (
              <div style={{ display: "flex", alignItems: "flex-start", gap: 6, fontSize: 11, color: "var(--muted)" }}>
                <AlertTriangle style={{ width: 12, height: 12, marginTop: 1 }} />
                Select Resolve on a queue row. A verdict requires a written rationale.
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 9 }}>
                <div className="toolbar">
                  {["MALICIOUS", "UNCERTAIN", "BENIGN"].map((option) => (
                    <button key={option} className={`btn btn-sm ${verdict === option ? "btn-primary" : ""}`} onClick={() => setVerdict(option)}>
                      {option}
                    </button>
                  ))}
                </div>
                <textarea
                  className="field"
                  value={rationale}
                  onChange={(event) => setRationale(event.target.value)}
                  placeholder="Analyst rationale (required)"
                  rows={4}
                />
                <div className="toolbar">
                  <button className="btn btn-primary" onClick={handleResolve}>
                    <CheckCircle2 style={{ width: 11, height: 11 }} /> Submit verdict
                  </button>
                  <button className="btn" onClick={() => setSelected(null)}>Cancel</button>
                </div>
              </div>
            )}
          </Panel>

          <Panel title="Policy versions" meta={`${versions.length} persisted`} flush>
            {versions.length === 0 ? (
              <Empty title="No persisted versions">Apply a recalibration to create one.</Empty>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Version</th>
                    <th>Thresholds</th>
                    <th>Labels</th>
                    <th>Acc.</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {versions.map((item) => (
                    <tr key={item.version}>
                      <td className="mono" style={{ fontSize: 10, color: "var(--signal)" }}>{item.version}</td>
                      <td className="mono" style={{ fontSize: 10 }}>{item.uncertain_threshold.toFixed(2)} / {item.malicious_threshold.toFixed(2)}</td>
                      <td className="mono" style={{ fontSize: 10 }}>{item.samples}</td>
                      <td className="mono" style={{ fontSize: 10, color: "var(--ok)" }}>{(item.after_accuracy * 100).toFixed(0)}%</td>
                      <td style={{ textAlign: "right" }}>
                        {item.applied ? (
                          <Badge tone="ok">ACTIVE</Badge>
                        ) : (
                          <button className="btn btn-sm" onClick={() => handleActivateVersion(item.version)}>Activate</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}
