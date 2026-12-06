"use client";

import { useEffect, useState } from "react";
import { AlertTriangle, RefreshCw, ShieldCheck } from "lucide-react";
import { fetchAllAuditTrails, verifyAuditChain } from "@/lib/api";
import { Badge, Empty, PageHeader, Panel, Stat, formatTime } from "@/components/ui";

export default function AuditTrailPage() {
  const [auditRecords, setAuditRecords] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [verificationResult, setVerificationResult] = useState<any>(null);

  useEffect(() => {
    fetchAllAuditTrails()
      .then((data) => {
        setAuditRecords(data || []);
        setLoading(false);
      })
      .catch((err) => {
        console.error("Error fetching audit trails:", err);
        setLoading(false);
      });
  }, []);

  const handleVerifyIntegrity = async () => {
    setVerifying(true);
    setVerificationResult(null);
    try {
      const res = await verifyAuditChain();
      setVerificationResult(res);
    } catch (err) {
      console.error("Verification failed:", err);
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 1100 }}>
      <PageHeader
        eyebrow="System"
        title="Audit trail"
        subtitle="Every reasoning step, tool invocation, decision, and containment override appends to a SHA-256 hash chain. Integrity can be verified at any time."
        actions={
          <button className="btn btn-primary" onClick={handleVerifyIntegrity} disabled={verifying}>
            {verifying ? <RefreshCw style={{ width: 11, height: 11, animation: "spin 0.6s linear infinite" }} /> : <ShieldCheck style={{ width: 11, height: 11 }} />}
            {verifying ? "Verifying…" : "Verify integrity"}
          </button>
        }
      />

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: 8 }}>
        <Stat label="Audit blocks" value={loading ? "—" : auditRecords.length} />
        <Stat
          label="Chain status"
          value={verificationResult ? (verificationResult.verified ? "Verified" : "Tampered") : "Not checked"}
          tone={verificationResult ? (verificationResult.verified ? "ok" : "danger") : "neutral"}
          note={verificationResult ? `${verificationResult.total_records ?? 0} blocks checked` : "Run a verification"}
        />
        <Stat label="Latest event" value={loading || auditRecords.length === 0 ? "—" : auditRecords[auditRecords.length - 1]?.event_type || "—"} mono={false} />
      </div>

      {verificationResult && (
        <div
          style={{
            display: "flex",
            alignItems: "flex-start",
            gap: 8,
            padding: "9px 11px",
            border: `1px solid ${verificationResult.verified ? "#b3cdbd" : "#d9b3ad"}`,
            borderLeft: `3px solid ${verificationResult.verified ? "var(--ok)" : "var(--danger)"}`,
            background: verificationResult.verified ? "var(--ok-soft)" : "var(--danger-soft)",
            borderRadius: 2,
          }}
        >
          {verificationResult.verified ? (
            <ShieldCheck style={{ width: 13, height: 13, color: "var(--ok)", flexShrink: 0, marginTop: 2 }} />
          ) : (
            <AlertTriangle style={{ width: 13, height: 13, color: "var(--danger)", flexShrink: 0, marginTop: 2 }} />
          )}
          <div>
            <div style={{ fontSize: 11.5, fontWeight: 600, color: verificationResult.verified ? "var(--ok)" : "var(--danger)" }}>
              {verificationResult.status_message}
            </div>
            <div style={{ fontSize: 10.5, color: "var(--muted)", marginTop: 1 }}>
              Verified {verificationResult.total_records} audit blocks. Hash linkage {verificationResult.verified ? "intact" : "broken"}.
            </div>
          </div>
        </div>
      )}

      <Panel title="Hash chain" meta={`${auditRecords.length} blocks`} flush>
        {loading ? (
          <div className="empty">Loading audit records…</div>
        ) : auditRecords.length === 0 ? (
          <Empty title="No audit records">
            Ingest an alert and run an investigation to generate audit events.
          </Empty>
        ) : (
          <div>
            {auditRecords.map((record, index) => (
              <div
                key={record.id}
                style={{
                  padding: "10px 12px",
                  borderBottom: index < auditRecords.length - 1 ? "1px solid var(--rule)" : "none",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, flexWrap: "wrap", marginBottom: 7 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                    <span className="mono" style={{ fontSize: 10.5, fontWeight: 600, color: "var(--signal)" }}>Block #{index + 1}</span>
                    <span className="mono" style={{ fontSize: 9.5, color: "var(--muted)" }}>{record.audit_id}</span>
                    <span className="badge">{record.event_type}</span>
                  </div>
                  <span className="mono" style={{ fontSize: 9.5, color: "var(--muted)" }}>{formatTime(record.timestamp)}</span>
                </div>

                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 7, marginBottom: 7 }}>
                  <div style={{ background: "var(--surface-2)", border: "1px solid var(--rule)", borderRadius: 2, padding: "6px 8px" }}>
                    <div className="eyebrow" style={{ fontSize: 9, marginBottom: 3 }}>Previous SHA-256</div>
                    <div className="mono" style={{ fontSize: 9.5, color: "var(--muted)", wordBreak: "break-all" }}>{record.previous_hash}</div>
                  </div>
                  <div style={{ background: "var(--surface-2)", border: "1px solid var(--rule)", borderRadius: 2, padding: "6px 8px" }}>
                    <div className="eyebrow" style={{ fontSize: 9, marginBottom: 3 }}>Current SHA-256</div>
                    <div className="mono" style={{ fontSize: 9.5, color: "var(--ink-2)", fontWeight: 600, wordBreak: "break-all" }}>{record.current_hash}</div>
                  </div>
                </div>

                <div style={{ fontSize: 11, color: "var(--ink-2)", lineHeight: 1.55, wordBreak: "break-word" }}>{record.event_content}</div>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}
