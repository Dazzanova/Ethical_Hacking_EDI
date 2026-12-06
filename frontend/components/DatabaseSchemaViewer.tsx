"use client";

import { Database, Key, Table } from "lucide-react";

const TABLES_SCHEMA = [
  {
    name: "alerts",
    pk: "id",
    fields: [
      { name: "id", type: "Integer (PK)" },
      { name: "alert_id", type: "String (unique)" },
      { name: "type", type: "String" },
      { name: "severity", type: "String" },
      { name: "source_ip", type: "String" },
      { name: "destination_ip", type: "String" },
      { name: "target_asset", type: "String" },
      { name: "status", type: "String" },
      { name: "timestamp", type: "String" },
    ],
    relations: ["evidence", "tool_calls", "decisions", "audit_trails"],
  },
  {
    name: "evidence",
    pk: "id",
    fields: [
      { name: "id", type: "Integer (PK)" },
      { name: "evidence_id", type: "String (unique)" },
      { name: "alert_id", type: "FK → alerts" },
      { name: "tool_name", type: "String" },
      { name: "evidence_score", type: "Float" },
      { name: "trust_tier", type: "String" },
      { name: "trust_weight", type: "Float" },
      { name: "reason", type: "Text" },
    ],
    relations: ["alerts"],
  },
  {
    name: "decisions",
    pk: "id",
    fields: [
      { name: "id", type: "Integer (PK)" },
      { name: "alert_id", type: "FK → alerts" },
      { name: "confidence", type: "Float" },
      { name: "classification", type: "String" },
      { name: "action", type: "String" },
      { name: "scoring_method", type: "String" },
      { name: "decision_reason", type: "Text" },
    ],
    relations: ["alerts", "audit_trails"],
  },
  {
    name: "audit_trails",
    pk: "id",
    fields: [
      { name: "id", type: "Integer (PK)" },
      { name: "audit_id", type: "String (unique)" },
      { name: "alert_id", type: "FK → alerts" },
      { name: "decision_id", type: "FK → decisions" },
      { name: "event_type", type: "String" },
      { name: "previous_hash", type: "String" },
      { name: "current_hash", type: "String" },
      { name: "verification_status", type: "String" },
    ],
    relations: ["alerts", "decisions"],
  },
  {
    name: "scenarios",
    pk: "id",
    fields: [
      { name: "id", type: "Integer (PK)" },
      { name: "scenario_id", type: "String (unique)" },
      { name: "name", type: "String" },
      { name: "category", type: "String" },
      { name: "expected_result", type: "String" },
      { name: "configuration", type: "Text" },
    ],
    relations: ["evaluations"],
  },
  {
    name: "evaluations",
    pk: "id",
    fields: [
      { name: "id", type: "Integer (PK)" },
      { name: "scenario_id", type: "FK → scenarios" },
      { name: "agent_version", type: "String" },
      { name: "confidence", type: "Float" },
      { name: "predicted_class", type: "String" },
      { name: "egar", type: "Float" },
      { name: "false_positive", type: "Boolean" },
      { name: "ttfc", type: "Float" },
    ],
    relations: ["scenarios"],
  },
  {
    name: "tool_calls",
    pk: "id",
    fields: [
      { name: "id", type: "Integer (PK)" },
      { name: "alert_id", type: "FK → alerts" },
      { name: "tool_name", type: "String" },
      { name: "input_query", type: "Text" },
      { name: "execution_time_ms", type: "Float" },
    ],
    relations: ["alerts"],
  },
];

export default function DatabaseSchemaViewer() {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 8,
          padding: "9px 11px",
          border: "1px solid var(--rule)",
          background: "var(--surface-2)",
          borderRadius: 2,
        }}
      >
        <Database style={{ width: 15, height: 15, color: "var(--signal)" }} />
        <div>
          <div style={{ fontSize: 12, fontWeight: 600 }}>Relational schema</div>
          <div className="mono" style={{ fontSize: 9.5, color: "var(--muted)" }}>SQLAlchemy · SQLite / PostgreSQL</div>
        </div>
        <span className="badge" style={{ marginLeft: "auto" }}>{TABLES_SCHEMA.length} entities</span>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: 8 }}>
        {TABLES_SCHEMA.map((table) => (
          <div key={table.name} style={{ border: "1px solid var(--rule)", borderRadius: 2, background: "var(--surface)", overflow: "hidden" }}>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 5,
                padding: "7px 9px",
                borderBottom: "1px solid var(--rule)",
                background: "var(--surface-2)",
              }}
            >
              <Table style={{ width: 11, height: 11, color: "var(--signal)" }} />
              <span className="mono" style={{ fontSize: 10.5, fontWeight: 600, color: "var(--signal)" }}>{table.name}</span>
            </div>
            <div style={{ padding: "4px 0" }}>
              {table.fields.map((field) => (
                <div key={field.name} style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "2px 9px", gap: 8 }}>
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 10, color: "var(--ink-2)" }}>
                    {field.name === table.pk ? <Key style={{ width: 9, height: 9, color: "var(--warn)" }} /> : <span style={{ width: 9, color: "var(--muted)" }}>·</span>}
                    <span className="mono">{field.name}</span>
                  </span>
                  <span style={{ fontSize: 9, color: "var(--muted)", whiteSpace: "nowrap" }}>{field.type}</span>
                </div>
              ))}
            </div>
            <div style={{ padding: "5px 9px", borderTop: "1px solid var(--rule)", fontSize: 9, color: "var(--muted)" }}>
              relations: {table.relations.join(", ")}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
