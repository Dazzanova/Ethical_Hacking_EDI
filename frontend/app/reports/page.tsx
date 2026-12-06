"use client";

import { Download, FileSpreadsheet, FileText } from "lucide-react";
import { getReportDownloadUrl } from "@/lib/api";
import { PageHeader, Panel } from "@/components/ui";

const REPORTS = [
  {
    type: "incident",
    title: "Incident investigation report",
    desc: "Alerts, tool lookups, confidence scores, classifications, and actions taken.",
    icon: FileText,
  },
  {
    type: "evaluation",
    title: "Evaluation report",
    desc: "Benchmark scores, EGAR metrics, false-positive rates, and baseline comparison.",
    icon: FileSpreadsheet,
  },
  {
    type: "audit",
    title: "Audit chain report",
    desc: "Complete hash-chain records, block IDs, previous and current hashes, integrity status.",
    icon: FileText,
  },
  {
    type: "scenarios",
    title: "Scenario configuration report",
    desc: "Predefined and custom adversarial scenarios with expected classifications.",
    icon: FileSpreadsheet,
  },
];

export default function ReportsPage() {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 900 }}>
      <PageHeader
        eyebrow="Evaluate"
        title="Reports"
        subtitle="Download the current persisted records as CSV. These exports reflect the database state at download time."
      />

      <Panel flush>
        {REPORTS.map((report, index) => {
          const Icon = report.icon;
          return (
            <div
              key={report.type}
              style={{
                display: "flex",
                alignItems: "center",
                gap: 12,
                padding: "12px 14px",
                borderBottom: index < REPORTS.length - 1 ? "1px solid var(--rule)" : "none",
              }}
            >
              <div
                style={{
                  width: 30,
                  height: 30,
                  borderRadius: 2,
                  background: "var(--surface-2)",
                  border: "1px solid var(--rule)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  flexShrink: 0,
                }}
              >
                <Icon style={{ width: 13, height: 13, color: "var(--signal)" }} />
              </div>

              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontSize: 12, fontWeight: 600 }}>{report.title}</div>
                <div style={{ fontSize: 10.5, color: "var(--muted)", lineHeight: 1.5, marginTop: 1 }}>{report.desc}</div>
              </div>

              <a href={getReportDownloadUrl(report.type)} download className="btn" style={{ textDecoration: "none", flexShrink: 0 }}>
                <Download style={{ width: 11, height: 11 }} /> CSV
              </a>
            </div>
          );
        })}
      </Panel>
    </div>
  );
}
