const API_BASE = process.env.NEXT_PUBLIC_API_URL || "/api/backend";

async function apiFetch(url: string, init?: RequestInit) {
  const method = (init?.method || "GET").toUpperCase();
  const headers = new Headers(init?.headers || {});
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    const sessionResponse = await fetch("/api/session", { cache: "no-store" });
    if (!sessionResponse.ok) {
      window.location.assign(new URL("/api/auth/login", window.location.origin));
      throw new Error("Session expired; redirecting to organization sign-in");
    }
    const session = await sessionResponse.json();
    if (typeof session.csrfToken !== "string") throw new Error("CSRF token is unavailable");
    headers.set("X-CSRF-Token", session.csrfToken);
  }
  const res = await fetch(url, {
    ...init,
    headers,
    credentials: "same-origin",
  });
  if (res.status === 401) window.location.assign(new URL("/api/auth/login", window.location.origin));
  if (!res.ok) {
    let detail = "";
    try {
      const body = await res.clone().json();
      detail = typeof body.detail === "string" ? `: ${body.detail}` : "";
    } catch {
      // Some upstream errors are not JSON; preserve the status either way.
    }
    throw new Error(`${init?.method || "GET"} ${url} failed with ${res.status}${detail}`);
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
  const res = await apiFetch(`${API_BASE}/incidents/${encodeURIComponent(alertId)}/investigate`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Idempotency-Key": crypto.randomUUID() },
    body: JSON.stringify({ scoring_method: scoringMethod }),
  });
  return res.json();
}

export async function fetchInvestigationJob(jobId: string) {
  const res = await apiFetch(`${API_BASE}/investigation-jobs/${encodeURIComponent(jobId)}`, { cache: "no-store" });
  return res.json();
}

export async function fetchLatestInvestigation(alertId: string) {
  const res = await apiFetch(`${API_BASE}/incidents/${encodeURIComponent(alertId)}/investigations/latest`, { cache: "no-store" });
  return res.json();
}

export async function cancelInvestigation(jobId: string) {
  const res = await apiFetch(`${API_BASE}/investigation-jobs/${encodeURIComponent(jobId)}/cancel`, { method: "POST" });
  return res.json();
}

export async function simulateContainment(alertId: string) {
  const res = await apiFetch(`${API_BASE}/incidents/${encodeURIComponent(alertId)}/actions/simulate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action: "ISOLATE_HOST", idempotency_key: crypto.randomUUID() }),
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
    headers: { "Content-Type": "application/json" },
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
) {
  const res = await apiFetch(
    `${API_BASE}/containment-candidates/${encodeURIComponent(candidateId)}/approve`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    },
  );
  return res.json();
}

export async function rejectContainmentCandidate(
  candidateId: string,
  payload: { note?: string } = {},
) {
  const res = await apiFetch(
    `${API_BASE}/containment-candidates/${encodeURIComponent(candidateId)}/reject`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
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

export async function claimTier2Alert(alertId: string) {
  const res = await apiFetch(`${API_BASE}/tier2/${encodeURIComponent(alertId)}/claim`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
  return res.json();
}

export async function resolveTier2Alert(
  alertId: string,
  payload: { verdict: string; rationale: string },
) {
  const res = await apiFetch(`${API_BASE}/tier2/${encodeURIComponent(alertId)}/resolve`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return res.json();
}

export async function fetchFeedback() {
  const res = await apiFetch(`${API_BASE}/feedback`, { cache: "no-store" });
  return res.json();
}

export async function recalibratePolicy(apply: boolean = false) {
  const res = await apiFetch(`${API_BASE}/feedback/recalibrate?apply=${apply ? "true" : "false"}`, {
    method: "POST",
  });
  return res.json();
}

export async function fetchPolicyVersions() {
  const res = await apiFetch(`${API_BASE}/evaluation/policy/versions`, { cache: "no-store" });
  return res.json();
}

export async function activatePolicyVersion(version: string) {
  const res = await apiFetch(
    `${API_BASE}/evaluation/policy/versions/${encodeURIComponent(version)}/activate`,
    { method: "POST" },
  );
  return res.json();
}

export async function updateOperatorAuthorization(payload: { operator_id: string; role?: "analyst" | "tier2" | "admin"; active?: boolean }) {
  const res = await apiFetch(`${API_BASE}/admin/operators/authorization`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  return res.json();
}

export async function revokeOperatorSessions(operatorId: string) {
  const res = await apiFetch(`${API_BASE}/admin/operators/sessions/revoke`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ operator_id: operatorId }),
  });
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

export async function generateScenarios(count: number = 5, seed: number = 0) {
  const res = await apiFetch(
    `${API_BASE}/scenarios/generate?count=${count}&seed=${seed}`,
    { method: "POST" },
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
