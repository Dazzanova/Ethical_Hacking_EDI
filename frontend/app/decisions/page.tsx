"use client";

import { useEffect, useState } from "react";
import { Lock } from "lucide-react";
import { fetchAllDecisions } from "@/lib/api";
import { useConfidencePolicy, type ConfidencePolicy } from "@/lib/useConfidencePolicy";
import { Badge, Empty, PageHeader, Panel, formatTime, toneForClassification } from "@/components/ui";

interface DecisionRule {
  range: string;
  label: "MALICIOUS" | "UNCERTAIN" | "BENIGN";
  action: string;
  description: string;
}

function buildDecisionRules(policy: ConfidencePolicy): DecisionRule[] {
  const uncertain = policy.uncertain_threshold.toFixed(2);
  const malicious = policy.malicious_threshold.toFixed(2);
  const belowMalicious = Math.max(0, policy.malicious_threshold - 0.01).toFixed(2);

  return [
    {
      range: `≥ ${malicious}`,
      label: "MALICIOUS",
      action: "Simulated containment",
      description: "Confidence meets the malicious threshold. Containment is simulated by default; real execution requires an admin actor and the real-actions environment flag.",
    },
    {
      range: `${uncertain} – ${belowMalicious}`,
      label: "UNCERTAIN",
      action: "Escalate to Tier-2",
      description: "Evidence is present but insufficient for automated containment. Human review is required.",
    },
    {
      range: `< ${uncertain}`,
      label: "BENIGN",
      action: "Log and monitor",
      description: "Confidence is below the action threshold. Current evidence does not support containment or escalation.",
    },
  ];
}

function getDecisionRule(score: number, rules: DecisionRule[], policy: ConfidencePolicy): DecisionRule {
  if (score >= policy.malicious_threshold) return rules[0];
  if (score >= policy.uncertain_threshold) return rules[1];
  return rules[2];
}

function ThresholdBar({ score, policy }: { score: number; policy: ConfidencePolicy }) {
  const pct = Math.round(score * 100);
  const rules = buildDecisionRules(policy);
  const rule = getDecisionRule(score, rules, policy);
  const uncertainPct = policy.uncertain_threshold * 100;
  const maliciousPct = policy.malicious_threshold * 100;
  const tone = rule.label === "MALICIOUS" ? "var(--danger)" : rule.label === "UNCERTAIN" ? "var(--warn)" : "var(--ok)";

  return (
    <div>
      <div className="mono" style={{ display: "flex", justifyContent: "space-between", fontSize: 9.5, color: "var(--muted)", marginBottom: 5 }}>
        <span style={{ color: "var(--ok)" }}>BENIGN &lt; {policy.uncertain_threshold.toFixed(2)}</span>
        <span style={{ color: "var(--warn)" }}>UNCERTAIN {policy.uncertain_threshold.toFixed(2)}–{Math.max(0, policy.malicious_threshold - 0.01).toFixed(2)}</span>
        <span style={{ color: "var(--danger)" }}>MALICIOUS ≥ {policy.malicious_threshold.toFixed(2)}</span>
      </div>

      <div className="meter-track" style={{ height: 8 }}>
        <div style={{ position: "absolute", inset: 0, background: "var(--ok-soft)" }} />
        <div style={{ position: "absolute", left: `${uncertainPct}%`, width: `${maliciousPct - uncertainPct}%`, top: 0, bottom: 0, background: "var(--warn-soft)" }} />
        <div style={{ position: "absolute", left: `${maliciousPct}%`, right: 0, top: 0, bottom: 0, background: "var(--danger-soft)" }} />
        <div className="meter-fill" style={{ width: `${pct}%`, background: tone, opacity: 0.7, transition: "width 0.15s ease" }} />
        <div style={{ position: "absolute", left: `${uncertainPct}%`, top: 0, bottom: 0, width: 1, background: "var(--surface)" }} />
        <div style={{ position: "absolute", left: `${maliciousPct}%`, top: 0, bottom: 0, width: 1, background: "var(--surface)" }} />
      </div>

      <div className="mono" style={{ display: "flex", justifyContent: "space-between", fontSize: 9.5, color: "var(--muted)", marginTop: 4 }}>
        <span>0.00</span>
        <span style={{ color: tone, fontWeight: 600 }}>▲ {score.toFixed(2)}</span>
        <span>1.00</span>
      </div>
    </div>
  );
}

export default function DecisionCenterPage() {
  const policy = useConfidencePolicy();
  const decisionRules = buildDecisionRules(policy);
  const [testScore, setTestScore] = useState(0.5);
  const [realDecisions, setRealDecisions] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetchAllDecisions()
      .then((data) => {
        setRealDecisions(data || []);
        setLoading(false);
      })
      .catch((err) => {
        console.error("Failed to fetch decisions:", err);
        setLoading(false);
      });
  }, []);

  const rule = getDecisionRule(testScore, decisionRules, policy);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 1100 }}>
      <PageHeader
        eyebrow="Investigate"
        title="Decision center"
        subtitle="Deterministic thresholds applied to persisted decision records. The sandbox below is explanatory and does not write decisions."
        actions={
          <span className="badge badge-warn">
            <Lock style={{ width: 9, height: 9 }} /> SIMULATION DEFAULT
          </span>
        }
      />

      <Panel title="Decision history" meta={`${realDecisions.length} records`} flush>
        {loading ? (
          <div className="empty">Loading decision history…</div>
        ) : realDecisions.length === 0 ? (
          <Empty title="No decision records">
            Ingest an alert and run an investigation to create a decision.
          </Empty>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Alert</th>
                <th>Confidence</th>
                <th>Classification</th>
                <th>Action taken</th>
                <th>Scoring method</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              {realDecisions.map((decision) => {
                const decisionRule = getDecisionRule(decision.confidence || 0, decisionRules, policy);
                return (
                  <tr key={decision.id} className="data-row">
                    <td className="mono" style={{ fontSize: 10.5, color: "var(--signal)" }}>{decision.alert_id}</td>
                    <td className="mono" style={{ fontSize: 11, fontWeight: 600 }}>{((decision.confidence || 0) * 100).toFixed(0)}%</td>
                    <td><Badge tone={toneForClassification(decision.classification)}>{decision.classification}</Badge></td>
                    <td style={{ fontSize: 11 }}>{decision.action}</td>
                    <td className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{decision.scoring_method || "WEIGHTED_TRUST"}</td>
                    <td className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{formatTime(decision.timestamp)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </Panel>

      <Panel title="Confidence sandbox" meta="Local only · writes nothing">
        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
            <span style={{ fontSize: 11, color: "var(--muted)" }}>
              Move the score to see which deterministic band and action the policy selects.
            </span>
            <span className="mono" style={{ fontSize: 22, fontWeight: 600 }}>
              {Math.round(testScore * 100)}%
            </span>
          </div>

          <input
            type="range"
            min="0.00"
            max="1.00"
            step="0.01"
            value={testScore}
            onChange={(event) => setTestScore(parseFloat(event.target.value))}
            style={{ width: "100%", accentColor: "var(--signal)" }}
          />

          <ThresholdBar score={testScore} policy={policy} />
        </div>
      </Panel>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))", gap: 10 }}>
        {decisionRules.map((item) => (
          <div
            key={item.label}
            className="panel"
            style={{
              padding: 12,
              borderLeft: `3px solid ${item.label === "MALICIOUS" ? "var(--danger)" : item.label === "UNCERTAIN" ? "var(--warn)" : "var(--ok)"}`,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
              <Badge tone={toneForClassification(item.label)}>{item.label}</Badge>
              <span className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{item.range}</span>
            </div>
            <div style={{ marginTop: 7, fontSize: 12, fontWeight: 600 }}>{item.action}</div>
            <p style={{ marginTop: 4, fontSize: 10.5, color: "var(--muted)", lineHeight: 1.55 }}>{item.description}</p>
          </div>
        ))}
      </div>

      <div className="panel" style={{ padding: "10px 12px", borderLeft: "3px solid var(--warn)" }}>
        <div style={{ display: "flex", gap: 8 }}>
          <Lock style={{ width: 12, height: 12, color: "var(--warn)", flexShrink: 0, marginTop: 2 }} />
          <div>
            <div style={{ fontSize: 11, fontWeight: 600, color: "var(--warn)" }}>Simulation safeguard</div>
            <p style={{ fontSize: 10.5, color: "var(--muted)", lineHeight: 1.55, marginTop: 2 }}>
              Containment commands are routed to isolated simulation records. No firewall, host, or identity change occurs unless an admin explicitly enables real actions.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
