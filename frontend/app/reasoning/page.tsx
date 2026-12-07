"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { AlertCircle, ArrowRight, ChevronDown, ChevronUp, Calculator } from "lucide-react";
import { fetchAlerts, fetchEvidence, fetchAlertDetail } from "@/lib/api";
import { useConfidencePolicy, type ConfidencePolicy } from "@/lib/useConfidencePolicy";
import TrustBadge from "@/components/TrustBadge";
import { Badge, Empty, PageHeader, Panel, Stat } from "@/components/ui";

type Method = "WEIGHTED_TRUST" | "UNWEIGHTED_AVERAGE";

interface EvidenceItem {
  id?: string;
  evidence_id?: string;
  tool_name: string;
  evidence_type: string;
  trust_tier: "VERIFIED" | "CORROBORATED" | "UNTRUSTED";
  trust_weight: number;
  evidence_score: number;
  content?: string;
  reason?: string;
}

function getClassification(score: number, policy: ConfidencePolicy): "MALICIOUS" | "UNCERTAIN" | "BENIGN" {
  if (score >= policy.malicious_threshold) return "MALICIOUS";
  if (score >= policy.uncertain_threshold) return "UNCERTAIN";
  return "BENIGN";
}

function getRecommendedAction(cls: string, policy: ConfidencePolicy) {
  const malicious = policy.malicious_threshold.toFixed(2);
  const uncertain = policy.uncertain_threshold.toFixed(2);
  const belowMalicious = Math.max(0, policy.malicious_threshold - 0.01).toFixed(2);
  if (cls === "MALICIOUS") {
    return {
      action: "Simulated containment",
      reason: `Confidence meets the ${malicious} malicious threshold. Containment is simulated unless real actions are explicitly enabled.`,
      urgency: "Immediate",
    };
  }
  if (cls === "UNCERTAIN") {
    return {
      action: "Escalate to Tier-2",
      reason: `Confidence falls within the inconclusive band (${uncertain}–${belowMalicious}). Human review is required before containment.`,
      urgency: "Within 1 hour",
    };
  }
  return {
    action: "Log and monitor",
    reason: `Confidence is below the ${uncertain} threshold. Current evidence does not support active containment.`,
    urgency: "Routine",
  };
}

export default function AgentReasoningPage() {
  const policy = useConfidencePolicy();
  const [alerts, setAlerts] = useState<any[]>([]);
  const [selectedAlertId, setSelectedAlertId] = useState<string>("");
  const [selectedAlert, setSelectedAlert] = useState<any>(null);
  const [evidenceItems, setEvidenceItems] = useState<EvidenceItem[]>([]);
  const [method, setMethod] = useState<Method>("WEIGHTED_TRUST");
  const [calcOpen, setCalcOpen] = useState(false);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchAlerts()
      .then((data) => {
        setAlerts(data || []);
        if (data && data.length > 0) setSelectedAlertId(data[0].alert_id);
        setLoading(false);
      })
      .catch((err) => {
        console.error("Failed to fetch alerts:", err);
        setLoading(false);
      });
  }, []);

  useEffect(() => {
    if (!selectedAlertId) return;
    Promise.all([fetchAlertDetail(selectedAlertId), fetchEvidence(selectedAlertId)])
      .then(([alertDetail, evidenceData]) => {
        setSelectedAlert(alertDetail);
        setEvidenceItems(evidenceData || []);
        setLoading(false);
      })
      .catch((err) => {
        console.error("Failed to fetch alert details:", err);
        setLoading(false);
      });
  }, [selectedAlertId]);

  const hasEvidence = evidenceItems.length > 0;
  const totalWeighted = evidenceItems.reduce((acc, item) => acc + (item.evidence_score || 0) * (item.trust_weight || 0.2), 0);
  const totalWeight = evidenceItems.reduce((acc, item) => acc + (item.trust_weight || 0.2), 0);
  const unweightedAvg = hasEvidence
    ? evidenceItems.reduce((acc, item) => acc + (item.evidence_score || 0), 0) / evidenceItems.length
    : 0;

  const finalScore = hasEvidence
    ? method === "WEIGHTED_TRUST"
      ? totalWeight > 0
        ? totalWeighted / totalWeight
        : 0
      : unweightedAvg
    : 0;

  const confidencePct = Math.round(finalScore * 100);
  const classification = getClassification(finalScore, policy);
  const recommendation = getRecommendedAction(classification, policy);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 1100 }}>
      <PageHeader
        eyebrow="Investigate"
        title="Agent reasoning"
        subtitle="Recompute the decision from the persisted evidence. The weighted-trust view is the production path; the unweighted average is a comparison view."
        actions={
          <div className="toolbar">
            <select className="field" value={selectedAlertId} onChange={(event) => { setLoading(true); setSelectedAlertId(event.target.value); }} style={{ width: "auto", maxWidth: 300 }}>
              {alerts.map((alert) => (
                <option key={alert.alert_id} value={alert.alert_id}>
                  {alert.alert_id} — {alert.type} ({alert.severity})
                </option>
              ))}
            </select>
            <div style={{ display: "flex", gap: 0 }}>
              {(["WEIGHTED_TRUST", "UNWEIGHTED_AVERAGE"] as Method[]).map((option) => (
                <button
                  key={option}
                  className={`btn btn-sm ${method === option ? "btn-primary" : ""}`}
                  style={{ borderRadius: option === "WEIGHTED_TRUST" ? "2px 0 0 2px" : "0 2px 2px 0" }}
                  onClick={() => setMethod(option)}
                >
                  {option === "WEIGHTED_TRUST" ? "Weighted" : "Unweighted"}
                </button>
              ))}
            </div>
          </div>
        }
      />

      {loading && <div className="empty">Loading reasoning data for {selectedAlertId || "the queue"}…</div>}

      {!loading && !hasEvidence && (
        <Panel>
          <Empty
            title={selectedAlertId ? `No evidence gathered for ${selectedAlertId}` : "No alerts to reason over"}
            action={
              selectedAlertId ? (
                <Link href={`/investigate/${selectedAlertId}`} className="btn btn-primary" style={{ textDecoration: "none" }}>
                  Run investigation <ArrowRight style={{ width: 11, height: 11 }} />
                </Link>
              ) : undefined
            }
          >
            Evidence appears after the agent executes its tools against the database.
          </Empty>
        </Panel>
      )}

      {!loading && hasEvidence && (
        <>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: 8 }}>
            <Stat label="Confidence" value={`${confidencePct}%`} tone={classification === "MALICIOUS" ? "danger" : classification === "UNCERTAIN" ? "warn" : "ok"} />
            <Stat label="Classification" value={classification} tone={classification === "MALICIOUS" ? "danger" : classification === "UNCERTAIN" ? "warn" : "ok"} />
            <Stat label="Recommended action" value={recommendation.action} mono={false} />
            <Stat label="Urgency" value={recommendation.urgency} mono={false} />
            <Stat label="Evidence items" value={evidenceItems.length} note={`${totalWeight.toFixed(1)} total weight`} />
          </div>

          <Panel title="Decision basis" meta={`${selectedAlert?.severity || "—"} · ${selectedAlert?.type || "alert"}`}>
            <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) auto", gap: 12, alignItems: "start" }}>
              <div>
                <p style={{ fontSize: 11.5, color: "var(--ink-2)", lineHeight: 1.6 }}>{recommendation.reason}</p>
                <div style={{ marginTop: 8, display: "flex", gap: 6, flexWrap: "wrap" }}>
                  <Badge tone="info">{method === "WEIGHTED_TRUST" ? "weighted trust" : "unweighted average"}</Badge>
                  <Badge>uncertain ≥ {policy.uncertain_threshold.toFixed(2)}</Badge>
                  <Badge>malicious ≥ {policy.malicious_threshold.toFixed(2)}</Badge>
                </div>
              </div>
              <Link href={`/investigate/${selectedAlertId}`} className="btn" style={{ textDecoration: "none", whiteSpace: "nowrap" }}>
                Open investigation <ArrowRight style={{ width: 11, height: 11 }} />
              </Link>
            </div>
          </Panel>

          <Panel title="Evidence breakdown" meta={`${evidenceItems.length} items`} flush>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Tool</th>
                  <th>Type</th>
                  <th>Trust</th>
                  <th>Weight</th>
                  <th>Score</th>
                  <th>Finding</th>
                </tr>
              </thead>
              <tbody>
                {evidenceItems.map((item, index) => (
                  <tr key={item.id || item.evidence_id || index}>
                    <td style={{ fontSize: 11, fontWeight: 600 }}>{item.tool_name}</td>
                    <td style={{ fontSize: 10.5, color: "var(--muted)" }}>{item.evidence_type}</td>
                    <td><TrustBadge tier={item.trust_tier} weight={item.trust_weight} /></td>
                    <td className="mono" style={{ fontSize: 10.5 }}>{(item.trust_weight || 0.2).toFixed(1)}</td>
                    <td className="mono" style={{ fontSize: 11, fontWeight: 600 }}>{(item.evidence_score || 0).toFixed(2)}</td>
                    <td style={{ fontSize: 10.5, color: "var(--ink-2)", maxWidth: 420 }}>{item.content || item.reason || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Panel>

          <Panel
            title="Derivation"
            actions={
              <button className="btn btn-sm" onClick={() => setCalcOpen((value) => !value)}>
                <Calculator style={{ width: 10, height: 10 }} />
                {calcOpen ? <ChevronUp style={{ width: 10, height: 10 }} /> : <ChevronDown style={{ width: 10, height: 10 }} />}
              </button>
            }
          >
            {!calcOpen ? (
              <div style={{ fontSize: 11, color: "var(--muted)", display: "flex", alignItems: "center", gap: 5 }}>
                <AlertCircle style={{ width: 11, height: 11 }} />
                Expand to inspect the arithmetic used for this score.
              </div>
            ) : (
              <div className="mono" style={{ fontSize: 11, color: "var(--ink-2)", lineHeight: 1.7 }}>
                {method === "WEIGHTED_TRUST" ? (
                  <>
                    <div>confidence = Σ(score × weight) / Σ(weight)</div>
                    <div style={{ marginTop: 7, color: "var(--muted)" }}>
                      numerator = {evidenceItems.map((item) => `(${item.evidence_score} × ${item.trust_weight})`).join(" + ")} = {totalWeighted.toFixed(4)}
                    </div>
                    <div style={{ color: "var(--muted)" }}>
                      denominator = {evidenceItems.map((item) => item.trust_weight).join(" + ")} = {totalWeight.toFixed(2)}
                    </div>
                    <div style={{ marginTop: 7, fontWeight: 600, color: "var(--signal)" }}>
                      final = {totalWeighted.toFixed(4)} / {totalWeight.toFixed(2)} = {finalScore.toFixed(4)} ({confidencePct}%)
                    </div>
                  </>
                ) : (
                  <>
                    <div>confidence = Σ(score) / n</div>
                    <div style={{ marginTop: 7, color: "var(--muted)" }}>
                      numerator = {evidenceItems.map((item) => item.evidence_score).join(" + ")} ={" "}
                      {evidenceItems.reduce((acc, item) => acc + item.evidence_score, 0).toFixed(4)}
                    </div>
                    <div style={{ color: "var(--muted)" }}>n = {evidenceItems.length}</div>
                    <div style={{ marginTop: 7, fontWeight: 600, color: "var(--signal)" }}>
                      final = {unweightedAvg.toFixed(4)} ({Math.round(unweightedAvg * 100)}%)
                    </div>
                  </>
                )}
              </div>
            )}
          </Panel>
        </>
      )}
    </div>
  );
}
