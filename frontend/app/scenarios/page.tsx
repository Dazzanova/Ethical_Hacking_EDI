"use client";

import { useState } from "react";
import { CheckCircle2, Plus } from "lucide-react";
import { createScenario, generateScenarios } from "@/lib/api";
import { PageHeader, Panel } from "@/components/ui";

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <label className="eyebrow" style={{ display: "block", marginBottom: 4 }}>{label}</label>
      {children}
    </div>
  );
}

export default function ScenariosPage() {
  const [name, setName] = useState("Custom Adversarial Injection");
  const [alertType, setAlertType] = useState("Conflicting Telemetry");
  const [severity, setSeverity] = useState("HIGH");
  const [sourceIp, setSourceIp] = useState("192.168.10.99");
  const [targetAsset, setTargetAsset] = useState("FIN-SERVER-01");
  const [expectedResult, setExpectedResult] = useState("UNCERTAIN");
  const [creating, setCreating] = useState(false);
  const [success, setSuccess] = useState(false);
  const [error, setError] = useState("");
  const [batch, setBatch] = useState<{ count: number; scenarios: { name: string }[] } | null>(null);

  const handleCreate = async () => {
    setCreating(true);
    setSuccess(false);
    setError("");
    try {
      await createScenario({
        name,
        category: "User Custom",
        alert_type: alertType,
        severity,
        source_ip: sourceIp,
        target_asset: targetAsset,
        expected_result: expectedResult,
        description: `Custom test scenario evaluating ${alertType} against ${targetAsset}.`,
      });
      setSuccess(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scenario creation failed.");
    } finally {
      setCreating(false);
    }
  };

  const handleGenerateBatch = async () => {
    setCreating(true);
    setError("");
    try {
      const manifest = await generateScenarios(5, 0);
      setBatch(manifest);
      setSuccess(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Adversarial generation failed.");
    } finally {
      setCreating(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 900 }}>
      <PageHeader
        eyebrow="Evaluate"
        title="Scenario generator"
        subtitle="Create authored edge cases for the evaluation harness. These fixtures test the implemented policy path; they are not a sample of real-world traffic."
      />

      <Panel title="Scenario parameters">
        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
            <Field label="Scenario name">
              <input className="field" value={name} onChange={(event) => setName(event.target.value)} />
            </Field>
            <Field label="Alert type">
              <input className="field" value={alertType} onChange={(event) => setAlertType(event.target.value)} />
            </Field>
            <Field label="Severity">
              <select className="field" value={severity} onChange={(event) => setSeverity(event.target.value)}>
                {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((option) => (
                  <option key={option} value={option}>{option}</option>
                ))}
              </select>
            </Field>
            <Field label="Expected classification">
              <select className="field" value={expectedResult} onChange={(event) => setExpectedResult(event.target.value)}>
                {["MALICIOUS", "UNCERTAIN", "BENIGN"].map((option) => (
                  <option key={option} value={option}>{option}</option>
                ))}
              </select>
            </Field>
            <Field label="Source IP">
              <input className="field mono" value={sourceIp} onChange={(event) => setSourceIp(event.target.value)} />
            </Field>
            <Field label="Target asset">
              <input className="field mono" value={targetAsset} onChange={(event) => setTargetAsset(event.target.value)} />
            </Field>
          </div>

          {error && <div role="alert" className="badge" style={{ color: "var(--danger)", borderColor: "var(--danger)" }}>{error}</div>}

          <div className="toolbar">
            <button className="btn btn-primary" onClick={handleCreate} disabled={creating}>
              <Plus style={{ width: 11, height: 11 }} />
              {creating ? "Generating…" : "Generate test scenario"}
            </button>
            <button className="btn" onClick={handleGenerateBatch} disabled={creating}>
              <Plus style={{ width: 11, height: 11 }} /> Generate adversarial batch
            </button>
            {success && (
              <span style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11, color: "var(--ok)" }}>
                <CheckCircle2 style={{ width: 12, height: 12 }} /> Scenario added to the benchmark suite
              </span>
            )}
          </div>

          {batch && (
            <div style={{ fontSize: 11, color: "var(--ink-2)", background: "var(--surface-2)", border: "1px solid var(--rule)", borderRadius: 2, padding: "7px 9px" }}>
              Generated {batch.count} adversarial scenarios: {batch.scenarios.map((item) => item.name).join(" · ")}
            </div>
          )}
        </div>
      </Panel>
    </div>
  );
}
