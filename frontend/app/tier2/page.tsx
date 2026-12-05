"use client";

import { useEffect, useState } from "react";
import { UserCheck, CheckCircle2, RefreshCw, AlertTriangle } from "lucide-react";
import {
  activatePolicyVersion,
  claimTier2Alert,
  fetchPolicyVersions,
  fetchTier2Queue,
  recalibratePolicy,
  resolveTier2Alert,
} from "@/lib/api";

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
  const [queue, setQueue] = useState<QueueItem[]>([]);
  const [analyst, setAnalyst] = useState("tier2@caira.local");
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
  }, []);

  useEffect(() => {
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
  }, []);

  const handleClaim = async (item: QueueItem) => {
    try {
      await claimTier2Alert(item.alert_id, analyst);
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
      await resolveTier2Alert(selected.alert_id, { analyst, verdict, rationale });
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
      await activatePolicyVersion(version, analyst);
      setMessage(`Activated policy ${version}.`);
      await refreshVersions();
    } catch (err) {
      setMessage(`Activation failed: ${err instanceof Error ? err.message : "unknown error"}`);
    }
  };

  return (
    <div style={{ maxWidth: 1000, display: "flex", flexDirection: "column", gap: 20 }}>
      <div style={{ paddingBottom: 16, borderBottom: "1px solid var(--border-subtle)" }}>
        <h1 style={{ fontSize: 15, fontWeight: 600, color: "var(--text-primary)", margin: 0 }}>
          Tier-2 Analyst Queue
        </h1>
        <p style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 4 }}>
          Review escalated investigations, record verdicts, and recalibrate the confidence policy from accumulated labels.
        </p>
      </div>

      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <label style={{ fontSize: 11, color: "var(--text-muted)" }}>Analyst</label>
        <input
          value={analyst}
          onChange={(event) => setAnalyst(event.target.value)}
          style={{
            padding: "6px 10px",
            fontSize: 11,
            background: "var(--bg-elevated)",
            border: "1px solid var(--border-subtle)",
            borderRadius: 4,
            color: "var(--text-primary)",
            width: 240,
          }}
        />
        <button className="btn-secondary" onClick={() => load()} style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
          <RefreshCw style={{ width: 11, height: 11 }} /> Refresh
        </button>
        <button className="btn-secondary" onClick={() => handleRecalibrate(false)}>
          Preview recalibration
        </button>
        <button
          className="btn-primary"
          onClick={() => handleRecalibrate(true)}
          disabled={!recalibration || recalibration.samples === 0}
        >
          Apply proposed policy
        </button>
      </div>

      {message && (
        <div style={{ fontSize: 11, color: "var(--text-secondary)", background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 4, padding: "8px 12px" }}>
          {message}
        </div>
      )}

      {recalibration && recalibration.samples > 0 && (
        <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 5, padding: "12px 16px", fontSize: 11, color: "var(--text-secondary)" }}>
          <strong style={{ color: "var(--text-primary)" }}>Recalibration preview</strong> · {recalibration.samples} labels ·
          accuracy {(recalibration.before.accuracy * 100).toFixed(0)}% → {(recalibration.after.accuracy * 100).toFixed(0)}%
          · uncertain {recalibration.proposed.uncertain_threshold.toFixed(2)} / malicious {recalibration.proposed.malicious_threshold.toFixed(2)}
          {recalibration.applied ? " · applied" : ""}
        </div>
      )}

      {versions.length > 0 && (
        <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 5, overflow: "hidden" }}>
          <div style={{ padding: "10px 14px", borderBottom: "1px solid var(--border-subtle)", background: "var(--bg-elevated)", fontSize: 10, fontWeight: 600, color: "var(--text-muted)", textTransform: "uppercase", letterSpacing: "0.06em" }}>
            Persisted policy versions
          </div>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 11 }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border-subtle)" }}>
                {["Version", "Thresholds", "Labels", "Accuracy", "Applied", "Created By", ""].map((heading) => (
                  <th key={heading} style={{ padding: "7px 14px", textAlign: "left", fontSize: 9, fontWeight: 600, color: "var(--text-muted)", textTransform: "uppercase" }}>
                    {heading}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {versions.map((item) => (
                <tr key={item.version} style={{ borderBottom: "1px solid var(--bg-surface)" }}>
                  <td style={{ padding: "7px 14px", fontFamily: "monospace", color: "var(--accent-blue)" }}>{item.version}</td>
                  <td style={{ padding: "7px 14px", fontFamily: "monospace", color: "var(--text-secondary)" }}>
                    {item.uncertain_threshold.toFixed(2)} / {item.malicious_threshold.toFixed(2)}
                  </td>
                  <td style={{ padding: "7px 14px", color: "var(--text-muted)" }}>{item.samples}</td>
                  <td style={{ padding: "7px 14px", color: "#34d399" }}>{(item.after_accuracy * 100).toFixed(0)}%</td>
                  <td style={{ padding: "7px 14px", color: item.applied ? "#34d399" : "var(--text-muted)" }}>{item.applied ? "ACTIVE" : "—"}</td>
                  <td style={{ padding: "7px 14px", color: "var(--text-muted)" }}>{item.created_by}</td>
                  <td style={{ padding: "7px 14px" }}>
                    {!item.applied && (
                      <button className="btn-secondary" style={{ fontSize: 10 }} onClick={() => handleActivateVersion(item.version)}>
                        Activate
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 5, overflow: "hidden" }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--border-subtle)", background: "var(--bg-elevated)" }}>
              {["Alert", "Type", "Confidence", "Status", "Claimed By", "Actions"].map((heading) => (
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
                <td colSpan={6} style={{ padding: 20, textAlign: "center", color: "var(--text-muted)" }}>
                  Loading queue…
                </td>
              </tr>
            )}
            {!loading && queue.length === 0 && (
              <tr>
                <td colSpan={6} style={{ padding: 20, textAlign: "center", color: "var(--text-muted)" }}>
                  No unresolved escalations.
                </td>
              </tr>
            )}
            {queue.map((item) => (
              <tr key={item.alert_id} style={{ borderBottom: "1px solid var(--bg-surface)" }}>
                <td style={{ padding: "9px 14px", fontFamily: "monospace", color: "var(--accent-blue)" }}>
                  {item.alert_id}
                </td>
                <td style={{ padding: "9px 14px", color: "var(--text-secondary)" }}>
                  {item.alert_type || "—"} {item.target_asset ? `· ${item.target_asset}` : ""}
                </td>
                <td style={{ padding: "9px 14px", fontFamily: "monospace", color: "#fbbf24" }}>
                  {(item.confidence * 100).toFixed(0)}%
                </td>
                <td style={{ padding: "9px 14px" }}>
                  <span style={{ fontSize: 10, fontWeight: 600, color: item.status === "CLAIMED" ? "#fbbf24" : "var(--text-muted)" }}>
                    {item.status}
                  </span>
                </td>
                <td style={{ padding: "9px 14px", color: "var(--text-muted)" }}>
                  {item.claimed_by || "—"}
                </td>
                <td style={{ padding: "9px 14px", display: "flex", gap: 6 }}>
                  {item.status !== "CLAIMED" && (
                    <button className="btn-secondary" onClick={() => handleClaim(item)} style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                      <UserCheck style={{ width: 11, height: 11 }} /> Claim
                    </button>
                  )}
                  <button className="btn-primary" onClick={() => setSelected(item)}>
                    Resolve
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {selected && (
        <div style={{ background: "var(--bg-surface)", border: "1px solid var(--border-subtle)", borderRadius: 5, padding: "16px 18px", display: "flex", flexDirection: "column", gap: 10 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <AlertTriangle style={{ width: 14, height: 14, color: "#fbbf24" }} />
            <strong style={{ fontSize: 12, color: "var(--text-primary)" }}>
              Resolve {selected.alert_id}
            </strong>
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            {["MALICIOUS", "UNCERTAIN", "BENIGN"].map((option) => (
              <button
                key={option}
                onClick={() => setVerdict(option)}
                className={verdict === option ? "btn-primary" : "btn-secondary"}
                style={{ fontSize: 10 }}
              >
                {option}
              </button>
            ))}
          </div>
          <textarea
            value={rationale}
            onChange={(event) => setRationale(event.target.value)}
            placeholder="Analyst rationale (required)"
            rows={3}
            style={{
              width: "100%",
              padding: "8px 10px",
              fontSize: 11,
              background: "var(--bg-elevated)",
              border: "1px solid var(--border-subtle)",
              borderRadius: 4,
              color: "var(--text-primary)",
              resize: "vertical",
            }}
          />
          <div style={{ display: "flex", gap: 8 }}>
            <button className="btn-primary" onClick={handleResolve} style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
              <CheckCircle2 style={{ width: 11, height: 11 }} /> Submit verdict
            </button>
            <button className="btn-secondary" onClick={() => setSelected(null)}>
              Cancel
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
