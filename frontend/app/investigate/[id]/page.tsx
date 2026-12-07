"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { AlertTriangle, CheckCircle2, Lock, Play, ShieldCheck } from "lucide-react";
import {
  escalateIncident,
  fetchAlertDetail,
  fetchAllDecisions,
  fetchEvidence,
  fetchIncidentAudit,
  runInvestigation,
  simulateContainment,
} from "@/lib/api";
import TrustBadge from "@/components/TrustBadge";
import ConfidenceGauge from "@/components/ConfidenceGauge";
import EvidenceGraph from "@/components/EvidenceGraph";
import ActionSimulationModal from "@/components/ActionSimulationModal";
import { Badge, Empty, PageHeader, Panel, Stat, formatTime, toneForClassification, toneForSeverity } from "@/components/ui";

const PIPELINE_STEPS = [
  "Ingested",
  "Normalized",
  "Investigation",
  "Evidence",
  "Trust",
  "Aggregation",
  "Confidence",
  "Decision",
  "Action",
  "Audit",
];

export default function IncidentInvestigationPage() {
  const params = useParams();
  const alertId = params.id as string;

  const [alert, setAlert] = useState<any>(null);
  const [evidenceList, setEvidenceList] = useState<any[]>([]);
  const [auditEvents, setAuditEvents] = useState<any[]>([]);
  const [investigationData, setInvestigationData] = useState<any>(null);
  const [persistedDecision, setPersistedDecision] = useState<any>(null);
  const [activeStepIndex, setActiveStepIndex] = useState(-1);
  const [isRunning, setIsRunning] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [modalDetails, setModalDetails] = useState<any>(null);
  const [error, setError] = useState("");
  const [loadState, setLoadState] = useState<"loading" | "ready" | "missing">("loading");

  const loadAlertAndEvidence = async () => {
    if (!alertId) return;
    try {
      const data = await fetchAlertDetail(alertId);
      setAlert(data);
      setLoadState("ready");
      const ev = await fetchEvidence(alertId);
      setEvidenceList(ev || []);
      const audit = await fetchIncidentAudit(alertId);
      setAuditEvents(audit || []);
      const decisions = await fetchAllDecisions();
      const match = (decisions || []).find((decision: any) => decision.alert_id === alertId) || null;
      setPersistedDecision(match);
    } catch (err) {
      console.error("Error loading alert/evidence:", err);
    }
  };

  useEffect(() => {
    if (!alertId) return;
    let cancelled = false;

    (async () => {
      try {
        const data = await fetchAlertDetail(alertId);
        if (cancelled) return;
        setAlert(data);
        setLoadState("ready");
        const ev = await fetchEvidence(alertId);
        if (cancelled) return;
        setEvidenceList(ev || []);
        const audit = await fetchIncidentAudit(alertId);
        if (cancelled) return;
        setAuditEvents(audit || []);
        const decisions = await fetchAllDecisions();
        if (cancelled) return;
        const match = (decisions || []).find((decision: any) => decision.alert_id === alertId) || null;
        setPersistedDecision(match);
      } catch (err) {
        console.error("Error loading alert/evidence:", err);
        if (!cancelled) setLoadState("missing");
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [alertId]);

  const handleStartInvestigation = async () => {
    setIsRunning(true);
    setError("");
    setActiveStepIndex(0);
    for (let i = 1; i <= PIPELINE_STEPS.length; i++) {
      await new Promise((resolve) => setTimeout(resolve, 200));
      setActiveStepIndex(i - 1);
    }
    try {
      const res = await runInvestigation(alertId);
      setInvestigationData(res);
      await loadAlertAndEvidence();

      const updatedAlert = await fetchAlertDetail(alertId);
      if (res.decision?.action?.includes("SIMULATED")) {
        setModalDetails({
          target_host: updatedAlert.target_asset,
          blocked_ip: updatedAlert.source_ip,
          containment_type: res.decision.action,
          safety_banner: "SIMULATION MODE — NO REAL INFRASTRUCTURE MODIFIED",
        });
        setModalOpen(true);
      }
    } catch (err) {
      setError(`Investigation failed: ${err instanceof Error ? err.message : "unknown error"}`);
      console.error("Investigation failed:", err);
    } finally {
      setIsRunning(false);
    }
  };

  const handleManualContainment = async () => {
    try {
      const res = await simulateContainment(alertId);
      if (!res.authorized || res.status === "DENIED") {
        setError(`Simulation denied: ${res.reason || "the action did not meet policy gates."}`);
        return;
      }
      setModalDetails({
        target_host: alert.target_asset,
        blocked_ip: alert.source_ip,
        containment_type: res.action || "ISOLATE_HOST",
        safety_banner: res.safety_banner,
      });
      setModalOpen(true);
      await loadAlertAndEvidence();
    } catch (err) {
      setError(`Simulated containment failed: ${err instanceof Error ? err.message : "unknown error"}`);
    }
  };

  const handleManualEscalation = async () => {
    try {
      await escalateIncident(alertId);
      await loadAlertAndEvidence();
    } catch (err) {
      setError(`Escalation failed: ${err instanceof Error ? err.message : "unknown error"}`);
    }
  };

  if (!alert) {
    if (loadState === "missing") {
      return (
        <div className="empty" style={{ gap: 8 }}>
          <strong>Alert not found</strong>
          No operational alert matches <span className="mono">{alertId}</span>. It may have been removed or the id is mistyped.
          <div style={{ marginTop: 10 }}>
            <Link href="/alerts" className="btn" style={{ textDecoration: "none" }}>
              Back to alert queue
            </Link>
          </div>
        </div>
      );
    }
    return <div className="empty">Loading incident telemetry for {alertId}…</div>;
  }

  const decision = investigationData?.decision ||
    (persistedDecision
      ? {
          confidence: persistedDecision.confidence ?? 0,
          classification: persistedDecision.classification || "PENDING",
          action: persistedDecision.action || "NO ACTION",
          decision_reason:
            persistedDecision.decision_reason ||
            `Persisted decision recorded at ${persistedDecision.timestamp || "an earlier time"}.`,
        }
      : {
          confidence: 0,
          classification: "PENDING",
          action: "AWAITING INVESTIGATION",
          decision_reason: "No persisted decision exists for this alert yet.",
        });

  const hasPersistedEvidence = evidenceList.length > 0 || auditEvents.length > 0;
  const pipelineDone = Boolean(investigationData) || hasPersistedEvidence;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 1240 }}>
      <ActionSimulationModal isOpen={modalOpen} onClose={() => setModalOpen(false)} actionDetails={modalDetails} />

      <PageHeader
        eyebrow="Investigate"
        title={alert.alert_id}
        subtitle={alert.type}
        actions={
          <>
            <button className="btn btn-primary" onClick={handleStartInvestigation} disabled={isRunning}>
              <Play style={{ width: 11, height: 11 }} />
              {isRunning ? "Running agent…" : "Start investigation"}
            </button>
            <button className="btn btn-danger" onClick={handleManualContainment}>
              <Lock style={{ width: 11, height: 11 }} /> Sim contain
            </button>
            <button className="btn" onClick={handleManualEscalation}>
              <AlertTriangle style={{ width: 11, height: 11 }} /> Escalate
            </button>
          </>
        }
      />

      {error && (
        <div style={{ padding: "7px 10px", background: "var(--danger-soft)", border: "1px solid #d9b3ad", color: "var(--danger)", fontSize: 11, borderRadius: 2 }}>
          {error}
        </div>
      )}

      <Panel title="Alert metadata">
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
            <Badge tone={toneForSeverity(alert.severity)}>{alert.severity}</Badge>
            <span className="badge">{alert.status}</span>
            <span className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{alert.timestamp?.substring(0, 19)}</span>
          </div>
          <p style={{ fontSize: 11.5, color: "var(--ink-2)", lineHeight: 1.6 }}>{alert.description}</p>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: 10, paddingTop: 9, borderTop: "1px solid var(--rule)" }}>
            <Stat label="Source IP" value={alert.source_ip || "—"} />
            <Stat label="Target asset" value={alert.target_asset || "—"} />
            <Stat label="User context" value={alert.user || "—"} mono={false} />
            <Stat label="Timestamp" value={formatTime(alert.timestamp)} />
          </div>
        </div>
      </Panel>

      <Panel title="Investigation pipeline" meta={isRunning ? "running" : pipelineDone ? "complete" : "not started"}>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(10, minmax(0, 1fr))", gap: 4 }}>
          {PIPELINE_STEPS.map((step, index) => {
            const isDone = pipelineDone || (isRunning && activeStepIndex > index);
            const isActive = isRunning && activeStepIndex === index;
            return (
              <div
                key={step}
                style={{
                  padding: "7px 4px",
                  borderRadius: 2,
                  textAlign: "center",
                  border: `1px solid ${isDone ? "#b3cdbd" : isActive ? "#dcc79a" : "var(--rule)"}`,
                  background: isDone ? "var(--ok-soft)" : isActive ? "var(--warn-soft)" : "var(--surface-2)",
                }}
              >
                <div className="mono" style={{ fontSize: 8.5, color: "var(--muted)", marginBottom: 2 }}>{String(index + 1).padStart(2, "0")}</div>
                <div style={{ fontSize: 8.5, fontWeight: 600, color: isDone ? "var(--ok)" : isActive ? "var(--warn)" : "var(--muted)", lineHeight: 1.25 }}>
                  {step}
                </div>
                {isDone && <CheckCircle2 style={{ width: 9, height: 9, color: "var(--ok)", margin: "3px auto 0" }} />}
              </div>
            );
          })}
        </div>
      </Panel>

      {auditEvents.length > 0 && (
        <Panel title="Persisted audit events" meta={`${auditEvents.length} events`} flush>
          <table className="data-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Event</th>
                <th>Actor</th>
                <th>Reasoning step</th>
              </tr>
            </thead>
            <tbody>
              {auditEvents.map((event: any, index: number) => {
                let payload: Record<string, unknown> = {};
                try {
                  payload = JSON.parse(event.event_content || "{}");
                } catch {
                  payload = {};
                }
                return (
                  <tr key={event.id || `${event.audit_id}-${index}`}>
                    <td className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{String(event.step_order || index + 1).padStart(2, "0")}</td>
                    <td className="mono" style={{ fontSize: 10, color: "var(--signal)", fontWeight: 600 }}>{event.event_type}</td>
                    <td style={{ fontSize: 10, color: "var(--muted)" }}>{String(payload.actor || "system")}</td>
                    <td style={{ fontSize: 10.5, color: "var(--ink-2)" }}>{event.reasoning_step}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </Panel>
      )}

      <Panel title="Investigative tools and evidence" meta={`${evidenceList.length} items`} flush>
        {evidenceList.length === 0 ? (
          <Empty title="No tools executed yet">
            Start an investigation to execute the agent tools against the database.
          </Empty>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>Tool</th>
                <th>Type</th>
                <th>Trust</th>
                <th>Score</th>
                <th>Finding</th>
              </tr>
            </thead>
            <tbody>
              {evidenceList.map((item: any, index: number) => (
                <tr key={item.id || item.evidence_id || index}>
                  <td style={{ fontSize: 11, fontWeight: 600 }}>{item.tool_name}</td>
                  <td style={{ fontSize: 10.5, color: "var(--muted)" }}>{item.evidence_type}</td>
                  <td><TrustBadge tier={item.trust_tier} weight={item.trust_weight} /></td>
                  <td className="mono" style={{ fontSize: 11 }}>{(item.evidence_score ?? 0).toFixed(2)}</td>
                  <td style={{ fontSize: 10.5, color: "var(--ink-2)", maxWidth: 460 }}>{item.content}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr) minmax(0, 1fr)", gap: 12 }}>
        <ConfidenceGauge confidence={decision.confidence} classification={decision.classification} />

        <Panel title="Decision rationale">
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            <div style={{ display: "flex", gap: 12 }}>
              <div style={{ flex: 1 }}>
                <div className="eyebrow" style={{ marginBottom: 3 }}>Classification</div>
                <Badge tone={toneForClassification(decision.classification)}>{decision.classification}</Badge>
              </div>
              <div style={{ flex: 1 }}>
                <div className="eyebrow" style={{ marginBottom: 3 }}>Action</div>
                <div style={{ fontSize: 11.5, fontWeight: 600 }}>{decision.action}</div>
              </div>
            </div>
            <div style={{ fontSize: 11, color: "var(--muted)", background: "var(--surface-2)", border: "1px solid var(--rule)", borderRadius: 2, padding: "7px 9px", lineHeight: 1.6 }}>
              {decision.decision_reason}
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 5, fontSize: 10, color: "var(--warn)" }}>
              <ShieldCheck style={{ width: 11, height: 11 }} /> Simulation mode is the default path.
            </div>
          </div>
        </Panel>
      </div>

      <Panel title="Evidence lineage">
        <EvidenceGraph
          alertId={alert.alert_id}
          alertType={alert.type}
          evidenceItems={evidenceList}
          confidence={decision.confidence}
          decision={decision}
        />
      </Panel>
    </div>
  );
}
