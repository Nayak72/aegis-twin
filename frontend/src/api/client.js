// Centralised API client. All data shown in the UI comes from these backend calls.
const BASE = import.meta.env.VITE_API_BASE || ''

export class ApiError extends Error {
  constructor(status, code, message, details) {
    super(message)
    this.status = status
    this.code = code
    this.details = details
  }
}

async function request(method, path, body, signal) {
  let res
  try {
    res = await fetch(`${BASE}${path}`, {
      method,
      // Custom header required by the backend for state-changing calls (CSRF guard). Any bearer token is added by the
      // Vite dev proxy from the AEGIS_API_TOKEN environment variable, so it never ships in the browser bundle.
      headers: { 'X-AegisTwin-Client': 'dashboard', ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal,
    })
  } catch (e) {
    if (e?.name === 'AbortError') throw e
    throw new ApiError(0, 'network_error', 'Backend unreachable – is the FastAPI server running on 127.0.0.1:8000?')
  }
  const text = await res.text()
  let data = null
  try { data = text ? JSON.parse(text) : null } catch { data = text }
  if (!res.ok) {
    const err = data && data.error
    throw new ApiError(res.status, err?.code || 'http_error', err?.message || `HTTP ${res.status}`, err?.details)
  }
  return data
}

const qs = (params) => new URLSearchParams(Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== ''))
const sc = (id) => `/api/scenarios/${encodeURIComponent(id)}`

// The four canonical scenario workspaces are the only user-facing workflow; incident ids never reach the UI.
export const api = {
  status: (signal) => request('GET', '/api/status', undefined, signal),
  environment: (signal) => request('GET', '/api/environment', undefined, signal),
  refreshEnvironment: () => request('POST', '/api/environment/refresh'),
  events: (params = {}, signal) => request('GET', `/api/events?${qs(params)}`, undefined, signal),
  threatRules: (signal) => request('GET', '/api/threat-rules', undefined, signal),
  ruleSuggestions: (signal) => request('GET', '/api/threat-rules/suggestions', undefined, signal),
  metrics: (signal) => request('GET', '/api/metrics', undefined, signal),
  monitoringHealth: (signal) => request('GET', '/api/monitoring/health', undefined, signal),
  evaluationCsvUrl: () => `${BASE}/api/metrics/evaluation.csv`,
  resetPreview: (body) => request('POST', '/api/lab/reset/preview', body || {}),
  reset: (body) => request('POST', '/api/lab/reset', body),

  scenarios: (signal) => request('GET', '/api/scenarios', undefined, signal),
  activeScenario: (signal) => request('GET', '/api/scenarios/active', undefined, signal),
  latestWorkflow: (mode, signal, scenarioId) => request('GET', `/api/scenarios/workflows/latest?${qs({ mode, scenario_id: scenarioId })}`, undefined, signal),
  executeFixtureWorkflow: (id, key) => request('POST', `${sc(id)}/execute-async`, { idempotency_key: key }),
  startRehearsal: (id, key) => request('POST', `${sc(id)}/rehearsal-async`, { idempotency_key: key }),
  rehearsal: (id, signal) => request('GET', `/api/scenarios/rehearsals/${encodeURIComponent(id)}`, undefined, signal),
  rehearsalHtmlUrl: (id) => `${BASE}/api/scenarios/rehearsals/${encodeURIComponent(id)}?format=html`,
  rehearsalHistory: (id, signal) => request('GET', `${sc(id)}/rehearsals`, undefined, signal),
  workspace: (id, signal) => request('GET', `${sc(id)}/workspace`, undefined, signal),
  evidence: (id, runId, signal) => request('GET', `${sc(id)}/evidence?${qs({ run_id: runId })}`, undefined, signal),
  liveEvidenceReadiness: (id, runId, signal) => request('GET', `${sc(id)}/live-evidence-readiness?${qs({ run_id: runId })}`, undefined, signal),
  latestEvidenceObservation: (id, runId, signal) => request('GET', `${sc(id)}/evidence-observations/latest?${qs({ run_id: runId })}`, undefined, signal),
  startEvidenceObservation: (id, runId, key) => request('POST', `${sc(id)}/evidence-observations`, { run_id: runId, idempotency_key: key }),
  graph: (id, { stage, strategyId, simulationId, runId } = {}, signal) =>
    request('GET', `${sc(id)}/graph?${qs({ stage, strategy_id: strategyId, simulation_id: simulationId, run_id: runId })}`, undefined, signal),
  strategies: (id, runId, signal) => request('GET', `${sc(id)}/strategies?${qs({ run_id: runId })}`, undefined, signal),
  history: (id, signal) => request('GET', `${sc(id)}/history`, undefined, signal),
  report: (id, runId, signal) => request('GET', `${sc(id)}/report?${qs({ run_id: runId })}`, undefined, signal),
  reportHtmlUrl: (id, runId) => `${BASE}${sc(id)}/report?${qs({ run_id: runId, format: 'html' })}`,
  previewScenario: (id) => request('POST', `${sc(id)}/preview`),
  previewLiveScope: (id) => request('POST', `${sc(id)}/live-scope-preview`),
  runScenario: (id, body) => request('POST', `${sc(id)}/run`, body || {}),
  analyze: (id, runId) => request('POST', `${sc(id)}/analyze`, { run_id: runId }),
  simulate: (id, runId) => request('POST', `${sc(id)}/simulate`, { run_id: runId }),
  approve: (id, body) => request('POST', `${sc(id)}/approve`, body),
  remediate: (id, body) => request('POST', `${sc(id)}/remediate`, body),
  verify: (id, runId) => request('POST', `${sc(id)}/verify`, { run_id: runId }),
  rollbackPreview: (id, runId) => request('POST', `${sc(id)}/rollback/preview`, { run_id: runId }),
  rollback: (id, body) => request('POST', `${sc(id)}/rollback`, body),
}
