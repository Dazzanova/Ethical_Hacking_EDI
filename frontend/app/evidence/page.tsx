"use client";

import React, { useEffect, useState } from "react";
import TrustBadge from "@/components/TrustBadge";
import EvidenceGraph from "@/components/EvidenceGraph";
import { fetchAllEvidence } from "@/lib/api";
import { Empty, PageHeader, Panel, Stat } from "@/components/ui";

const FILTER_OPTIONS = [
  { key: "ALL", label: "All" },
  { key: "VERIFIED", label: "Verified" },
  { key: "CORROBORATED", label: "Corroborated" },
  { key: "UNTRUSTED", label: "Untrusted" },
];

export default function EvidenceExplorerPage() {
  const [evidenceList, setEvidenceList] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [filterTier, setFilterTier] = useState("ALL");
  const [expanded, setExpanded] = useState<string | null>(null);

  useEffect(() => {
    fetchAllEvidence()
      .then((data) => {
        setEvidenceList(data || []);
        setLoading(false);
      })
      .catch((err) => {
        console.error("Failed to fetch evidence:", err);
        setLoading(false);
      });
  }, []);

  const tierCounts = {
    VERIFIED: evidenceList.filter((item) => item.trust_tier === "VERIFIED").length,
    CORROBORATED: evidenceList.filter((item) => item.trust_tier === "CORROBORATED").length,
    UNTRUSTED: evidenceList.filter((item) => item.trust_tier === "UNTRUSTED").length,
  };

  const filtered = filterTier === "ALL" ? evidenceList : evidenceList.filter((item) => item.trust_tier === filterTier);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 1240 }}>
      <PageHeader
        eyebrow="Investigate"
        title="Evidence"
        subtitle="Every collected evidence item with its trust tier, weight, source tool, and lineage. Trust tiers are assigned before aggregation; they are not inferred from model prose."
      />

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))", gap: 8 }}>
        <Stat label="Total evidence" value={loading ? "—" : evidenceList.length} />
        <Stat label="Verified" value={loading ? "—" : tierCounts.VERIFIED} tone="ok" note="Weight 1.0" />
        <Stat label="Corroborated" value={loading ? "—" : tierCounts.CORROBORATED} tone="info" note="Weight 0.6" />
        <Stat label="Untrusted" value={loading ? "—" : tierCounts.UNTRUSTED} tone="warn" note="Weight 0.2" />
      </div>

      <Panel
        title="Evidence records"
        meta={loading ? "loading" : `${filtered.length} shown`}
        actions={
          <div className="toolbar">
            {FILTER_OPTIONS.map((option) => (
              <button
                key={option.key}
                className={`btn btn-sm ${filterTier === option.key ? "btn-primary" : ""}`}
                onClick={() => setFilterTier(option.key)}
              >
                {option.label}
              </button>
            ))}
          </div>
        }
        flush
      >
        {loading ? (
          <div className="empty">Loading evidence records…</div>
        ) : filtered.length === 0 ? (
          <Empty title="No evidence items">
            Ingest an alert and run an investigation to collect evidence.
          </Empty>
        ) : (
          <table className="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Source</th>
                <th>Type</th>
                <th>Alert</th>
                <th>Score</th>
                <th>Trust</th>
                <th>Weight</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {filtered.map((item) => {
                const key = item.id || item.evidence_id;
                const isOpen = expanded === key;
                return (
                  <React.Fragment key={key}>
                    <tr
                      className="data-row"
                      style={{ cursor: "pointer" }}
                      onClick={() => setExpanded(isOpen ? null : key)}
                    >
                      <td className="mono" style={{ fontSize: 10, color: "var(--muted)" }}>{item.evidence_id || item.id}</td>
                      <td style={{ fontSize: 11, fontWeight: 600 }}>{item.tool_name}</td>
                      <td style={{ fontSize: 10.5, color: "var(--muted)" }}>{item.evidence_type}</td>
                      <td className="mono" style={{ fontSize: 10, color: "var(--signal)" }}>{item.alert_id}</td>
                      <td className="mono" style={{ fontSize: 11 }}>{(item.evidence_score ?? 0).toFixed(2)}</td>
                      <td><TrustBadge tier={item.trust_tier} weight={item.trust_weight} /></td>
                      <td className="mono" style={{ fontSize: 10.5, color: "var(--muted)" }}>{(item.trust_weight ?? 0.2).toFixed(1)}</td>
                      <td style={{ textAlign: "right", color: "var(--muted)", fontSize: 10 }}>{isOpen ? "▲" : "▼"}</td>
                    </tr>
                    {isOpen && (
                      <tr>
                        <td colSpan={8} style={{ background: "var(--surface-2)", padding: "0 12px 10px" }}>
                          <div style={{ background: "var(--surface)", border: "1px solid var(--rule)", borderRadius: 2, padding: "8px 10px" }}>
                            <div className="eyebrow" style={{ marginBottom: 4 }}>Evidence content</div>
                            <p style={{ fontSize: 11.5, color: "var(--ink-2)", lineHeight: 1.6 }}>{item.content}</p>
                            {item.reason && (
                              <div style={{ fontSize: 10.5, color: "var(--muted)", marginTop: 5 }}>
                                Trust rationale: {item.reason}
                              </div>
                            )}
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        )}
      </Panel>

      <Panel title="Evidence lineage" meta="Alert → evidence → aggregate → decision → action">
        <EvidenceGraph evidenceItems={evidenceList} />
      </Panel>
    </div>
  );
}
