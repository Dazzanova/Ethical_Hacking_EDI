"use client";

import { useEffect, useState } from "react";
import { CheckCircle2, Info, Play } from "lucide-react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from "recharts";
import MetricCard from "@/components/MetricCard";
import { fetchEvaluationResults, runEvaluationHarness } from "@/lib/api";
import { Badge, Empty, PageHeader, Panel, toneForClassification } from "@/components/ui";

const RULE = "#d9d7cf";
const MUTED = "#6f747a";

const TOOLTIP = {
  backgroundColor: "#fbfaf6",
  border: `1px solid ${RULE}`,
  borderRadius: 2,
  fontSize: 11,
  color: "#17191b",
};

function ClsBadge({ cls }: { cls?: string }) {
  return <Badge tone={toneForClassification(cls)}>{cls || "—"}</Badge>;
}

function ratio(value: any): string {
  if (typeof value !== "number" || Number.isNaN(value)) return "—";
  return `${(value * 100).toFixed(0)}%`;
}

export default function EvaluationHarnessPage() {
  const [evalData, setEvalData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [notImplementedError, setNotImplementedError] = useState(false);

  const loadResults = () => {
    fetchEvaluationResults()
      .then((data) => {
        if (data?.status === "not-yet-implemented" || data?.error) {
          setNotImplementedError(true);
        } else {
          setEvalData(data);
          setNotImplementedError(false);
        }
        setLoading(false);
      })
      .catch((err) => {
        console.error("Error loading evaluation data:", err);
        setNotImplementedError(true);
        setLoading(false);
      });
  };

  useEffect(() => {
    loadResults();
  }, []);

  const handleRunEvaluation = async () => {
    setRunning(true);
    setNotImplementedError(false);
    try {
      const res = await runEvaluationHarness("CAIRA-v1.0");
      if (res?.status === "not-yet-implemented") {
        setNotImplementedError(true);
      } else {
        await runEvaluationHarness("Baseline-Mock");
        loadResults();
      }
    } catch (err) {
      console.error("Evaluation run error:", err);
      setNotImplementedError(true);
    } finally {
      setRunning(false);
    }
  };

  const cairaMetrics = evalData?.caira_metrics || null;
  const baselineMetrics = evalData?.baseline_metrics || null;
  const scenarios = evalData?.scenarios || [];

  const benchmarkChartData =
    cairaMetrics && baselineMetrics
      ? [
          { metric: "EGAR", CAIRA: cairaMetrics.egar * 100, Baseline: baselineMetrics.egar * 100 },
          { metric: "FP rate", CAIRA: cairaMetrics.fp_rate * 100, Baseline: baselineMetrics.fp_rate * 100 },
          { metric: "Audit", CAIRA: cairaMetrics.audit_completeness * 100, Baseline: baselineMetrics.audit_completeness * 100 },
          { metric: "Traceability", CAIRA: cairaMetrics.traceability * 100, Baseline: baselineMetrics.traceability * 100 },
        ]
      : [];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 1240 }}>
      <PageHeader
        eyebrow="Evaluate"
        title="Adversarial evaluation harness"
        subtitle="Authored scenarios executed against the database. CAIRA metrics come from real tool calls, evidence, decisions, and the verified audit chain. The baseline is a synthetic rule mock, not an external system, so this is not a superiority claim."
        actions={
          <button className="btn btn-primary" onClick={handleRunEvaluation} disabled={running}>
            <Play style={{ width: 11, height: 11 }} />
            {running ? "Running suite…" : "Run evaluation suite"}
          </button>
        }
      />

      {notImplementedError && (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 8,
            padding: "8px 11px",
            background: "var(--warn-soft)",
            border: "1px solid #dcc79a",
            borderLeft: "3px solid var(--warn)",
            borderRadius: 2,
          }}
        >
          <Info style={{ width: 13, height: 13, color: "var(--warn)" }} />
          <div style={{ fontSize: 11, color: "var(--warn)" }}>
            Evaluation service unavailable. Start the backend and run the suite again.
          </div>
        </div>
      )}

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", gap: 8 }}>
        <MetricCard title="EGAR" value={loading ? "—" : ratio(cairaMetrics?.egar)} icon={CheckCircle2} color="green" />
        <MetricCard title="False positive" value={loading ? "—" : ratio(cairaMetrics?.fp_rate)} icon={Info} color="green" />
        <MetricCard title="Audit completeness" value={loading ? "—" : ratio(cairaMetrics?.audit_completeness)} icon={CheckCircle2} color="purple" />
        <MetricCard title="Traceability" value={loading ? "—" : ratio(cairaMetrics?.traceability)} icon={CheckCircle2} color="cyan" />
        <MetricCard title="Avg TTFC" value={loading || !cairaMetrics ? "—" : `${cairaMetrics.avg_ttfc.toFixed(1)}s`} icon={CheckCircle2} color="indigo" />
        <MetricCard title="Scenarios" value={loading ? "—" : scenarios.length} icon={CheckCircle2} color="blue" />
      </div>

      <Panel title="CAIRA vs synthetic rule baseline" meta="Percent">
        {benchmarkChartData.length === 0 ? (
          <Empty title="No benchmark data">Run the evaluation suite to populate the comparison.</Empty>
        ) : (
          <div style={{ height: 220 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={benchmarkChartData} margin={{ top: 6, right: 8, left: -10, bottom: 0 }}>
                <CartesianGrid strokeDasharray="2 3" stroke={RULE} vertical={false} />
                <XAxis dataKey="metric" fontSize={10} tick={{ fill: MUTED }} tickLine={false} axisLine={{ stroke: RULE }} />
                <YAxis fontSize={10} tick={{ fill: MUTED }} tickLine={false} axisLine={false} domain={[0, 100]} />
                <Tooltip contentStyle={TOOLTIP} />
                <Legend wrapperStyle={{ fontSize: 10, color: MUTED }} />
                <Bar dataKey="CAIRA" fill="#1f5c99" radius={[1, 1, 0, 0]} isAnimationActive={false} />
                <Bar dataKey="Baseline" fill="#94620f" radius={[1, 1, 0, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </Panel>

      <Panel title="Scenario results" meta={`${scenarios.length} rows`} flush>
        {loading ? (
          <div className="empty">Loading evaluation results…</div>
        ) : scenarios.length === 0 ? (
          <Empty title="No scenario results yet">Run the evaluation suite to execute the authored scenarios.</Empty>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Scenario</th>
                <th>Name</th>
                <th>Confidence</th>
                <th>Predicted</th>
                <th>Expected</th>
                <th>Action</th>
                <th>EGAR</th>
              </tr>
            </thead>
            <tbody>
              {scenarios.map((scenario: any, index: number) => (
                <tr key={scenario.id || index} className="data-row">
                  <td className="mono" style={{ fontSize: 10, color: "var(--signal)" }}>{scenario.scenario_id}</td>
                  <td style={{ fontSize: 11, fontWeight: 600 }}>{scenario.scenario_name}</td>
                  <td className="mono" style={{ fontSize: 11 }}>{(scenario.confidence || 0).toFixed(2)}</td>
                  <td><ClsBadge cls={scenario.predicted || scenario.predicted_class} /></td>
                  <td style={{ fontSize: 10.5, color: "var(--muted)" }}>{scenario.expected || scenario.expected_class}</td>
                  <td style={{ fontSize: 10.5, color: "var(--muted)" }}>{scenario.action}</td>
                  <td className="mono" style={{ fontSize: 11, color: "var(--ok)" }}>{ratio(scenario.egar ?? 1.0)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <p style={{ fontSize: 10.5, color: "var(--muted)", lineHeight: 1.6 }}>
        Scope: these are authored fixtures. They test the implemented policy path; they do not establish external validity, production accuracy, or superiority over deployed incident-response systems.
      </p>
    </div>
  );
}
