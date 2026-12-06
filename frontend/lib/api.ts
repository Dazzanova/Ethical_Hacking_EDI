const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000/api";
const API_KEY = process.env.NEXT_PUBLIC_CAIRA_API_KEY;

const AUTH_HEADERS: Record<string, string> = API_KEY
  ? { "X-API-Key": API_KEY }
  : {};

async function apiFetch(url: string, init?: RequestInit) {
  const res = await fetch(url, {
    ...init,
    headers: {
      ...AUTH_HEADERS,
      ...(init?.headers || {}),
    },
  });
  if (!res.ok) {
    throw new Error(`${init?.method || "GET"} ${url} failed with ${res.status}`);
  }
  return res;
}

export async function fetchMetrics() {
  const res = await apiFetch(`${API_BASE}/metrics`, { cache: "no-store" });
  return res.json();
}

export async function fetchAlerts(statusFilter?: string, severityFilter?: string) {
  let url = `${API_BASE}/alerts`;
  const params = new URLSearchParams();
  if (statusFilter) params.append("status_filter", statusFilter);
  if (severityFilter) params.append("severity_filter", severityFilter);
  if (params.toString()) url += `?${params.toString()}`;

  const res = await apiFetch(url, { cache: "no-store" });
  return res.json();
}

export async function fetchAlertDetail(alertId: string) {
  const res = await apiFetch(`${API_BASE}/alerts/${alertId}`, { cache: "no-store" });
  return res.json();
}

export async function ingestAlert(payload: any) {
  const res = await apiFetch(`${API_BASE}/alerts/ingest`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return res.json();
}

export async function runInvestigation(alertId: string, scoringMethod: string = "WEIGHTED_TRUST") {
  const res = await apiFetch(`${API_BASE}/incidents/${alertId}/investigate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ scoring_method: scoringMethod }),
  });
  return res.json();
}

export async function simulateContainment(alertId: string) {
  const res = await apiFetch(`${API_BASE}/incidents/${alertId}/simulate-containment`, {
    method: "POST",
  });
  return res.json();
}

export async function escalateIncident(alertId: string) {
  const res = await apiFetch(`${API_BASE}/incidents/${alertId}/escalate`, {
    method: "POST",
  });
  return res.json();
}

export async function fetchEvidence(alertId: string) {
  const res = await apiFetch(`${API_BASE}/evidence/${alertId}`, { cache: "no-store" });
  return res.json();
}

export async function fetchAllEvidence() {
  const res = await apiFetch(`${API_BASE}/evidence`, { cache: "no-store" });
  return res.json();
}

export async function fetchAllDecisions() {
  const res = await apiFetch(`${API_BASE}/decisions`, { cache: "no-store" });
  return res.json();
}

export async function fetchIncidentAudit(alertId: string) {
  const res = await apiFetch(`${API_BASE}/incidents/${alertId}/audit`, { cache: "no-store" });
  return res.json();
}

export async function fetchAllAuditTrails() {
  const res = await apiFetch(`${API_BASE}/audit/all`, { cache: "no-store" });
  return res.json();
}

export async function verifyAuditChain() {
  const res = await apiFetch(`${API_BASE}/audit/verify`, { method: "POST" });
  return res.json();
}

export async function fetchEvaluationResults() {
  const res = await apiFetch(`${API_BASE}/evaluation/results`, { cache: "no-store" });
  return res.json();
}

export async function fetchConfidencePolicy() {
  const res = await apiFetch(`${API_BASE}/evaluation/policy`, { cache: "no-store" });
  return res.json();
}

export async function fetchCalibrationReport(agentVersion: string = "CAIRA-v1.0") {
  const res = await apiFetch(
    `${API_BASE}/evaluation/calibration?agent_version=${encodeURIComponent(agentVersion)}`,
    { cache: "no-store" },
  );
  return res.json();
}

export async function runEvaluationHarness(agentVersion: string = "CAIRA-v1.0") {
  const res = await apiFetch(
    `${API_BASE}/evaluation/run?agent_version=${encodeURIComponent(agentVersion)}`,
    { method: "POST" },
  );
  return res.json();
}

export async function fetchIncidents() {
  const res = await apiFetch(`${API_BASE}/incidents`, { cache: "no-store" });
  return res.json();
}

export async function fetchIncidentDetail(incidentId: string) {
  const res = await apiFetch(`${API_BASE}/incidents/${encodeURIComponent(incidentId)}`, { cache: "no-store" });
  return res.json();
}

export async function simulateIncidentAction(
  alertId: string,
  payload: { action: string; idempotency_key: string; approved_by?: string },
) {
  const res = await apiFetch(`${API_BASE}/incidents/${encodeURIComponent(alertId)}/actions/simulate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return res.json();
}

export async function executeIncidentAction(
  alertId: string,
  payload: { action: string; idempotency_key: string; approved_by?: string },
) {
  const res = await apiFetch(`${API_BASE}/incidents/${encodeURIComponent(alertId)}/actions/execute`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Role": "admin",
      "X-Actor": "root@caira.local",
    },
    body: JSON.stringify(payload),
  });
  return res.json();
}

export async function fetchActionAdapters() {
  const res = await apiFetch(`${API_BASE}/actions/adapters`, { cache: "no-store" });
  return res.json();
}

export async function fetchContainmentCandidates() {
  const res = await apiFetch(`${API_BASE}/containment-candidates`, {
    cache: "no-store",
  });
  return res.json();
}

export async function approveContainmentCandidate(
  candidateId: string,
  payload: { note?: string; idempotency_key?: string } = {},
  role: string = "tier2",
) {
  const res = await apiFetch(
    `${API_BASE}/containment-candidates/${encodeURIComponent(candidateId)}/approve`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Role": role,
        "X-Actor": `${role}@caira.local`,
      },
      body: JSON.stringify(payload),
    },
  );
  return res.json();
}

export async function rejectContainmentCandidate(
  candidateId: string,
  payload: { note?: string } = {},
  role: string = "tier2",
) {
  const res = await apiFetch(
    `${API_BASE}/containment-candidates/${encodeURIComponent(candidateId)}/reject`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Role": role,
        "X-Actor": `${role}@caira.local`,
      },
      body: JSON.stringify(payload),
    },
  );
  return res.json();
}

export async function fetchActionExecutions() {
  const res = await apiFetch(`${API_BASE}/actions/executions`, { cache: "no-store" });
  return res.json();
}

export async function fetchTier2Queue() {
  const res = await apiFetch(`${API_BASE}/tier2/queue`, { cache: "no-store" });
  return res.json();
}

export async function claimTier2Alert(
  alertId: string,
  analyst: string,
  role: string = "tier2",
) {
  const res = await apiFetch(`${API_BASE}/tier2/${encodeURIComponent(alertId)}/claim`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Actor": analyst, "X-Role": role },
    body: JSON.stringify({ analyst }),
  });
  return res.json();
}

export async function resolveTier2Alert(
  alertId: string,
  payload: { analyst: string; verdict: string; rationale: string },
  role: string = "tier2",
) {
  const res = await apiFetch(`${API_BASE}/tier2/${encodeURIComponent(alertId)}/resolve`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Actor": payload.analyst,
      "X-Role": role,
    },
    body: JSON.stringify(payload),
  });
  return res.json();
}

export async function fetchFeedback() {
  const res = await apiFetch(`${API_BASE}/feedback`, { cache: "no-store" });
  return res.json();
}

export async function recalibratePolicy(
  apply: boolean = false,
  actor: string = "root@caira.local",
  role: string = "admin",
) {
  const res = await apiFetch(`${API_BASE}/feedback/recalibrate?apply=${apply ? "true" : "false"}`, {
    method: "POST",
    headers: { "X-Actor": actor, "X-Role": role },
  });
  return res.json();
}

export async function fetchPolicyVersions() {
  const res = await apiFetch(`${API_BASE}/evaluation/policy/versions`, { cache: "no-store" });
  return res.json();
}

export async function activatePolicyVersion(
  version: string,
  actor: string = "root@caira.local",
  role: string = "admin",
) {
  const res = await apiFetch(
    `${API_BASE}/evaluation/policy/versions/${encodeURIComponent(version)}/activate`,
    {
      method: "POST",
      headers: { "X-Actor": actor, "X-Role": role },
    },
  );
  return res.json();
}

export async function fetchScenarios() {
  const res = await apiFetch(`${API_BASE}/scenarios`, { cache: "no-store" });
  return res.json();
}

export async function createScenario(payload: any) {
  const res = await apiFetch(`${API_BASE}/scenarios`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return res.json();
}

export async function generateScenarios(
  count: number = 5,
  seed: number = 0,
  actor: string = "root@caira.local",
  role: string = "admin",
) {
  const res = await apiFetch(
    `${API_BASE}/scenarios/generate?count=${count}&seed=${seed}`,
    {
      method: "POST",
      headers: { "X-Actor": actor, "X-Role": role },
    },
  );
  return res.json();
}

export async function fetchDatabaseSchema() {
  const res = await apiFetch(`${API_BASE}/schema`, { cache: "no-store" });
  return res.json();
}

export function getReportDownloadUrl(reportType: string) {
  return `${API_BASE}/reports/${reportType}`;
}
