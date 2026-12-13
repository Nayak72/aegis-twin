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

// The operator CSRF token lives in memory only (never localStorage/sessionStorage). It is re-read from
// GET /api/lab/context (operator_session.csrf_token) after a reload; the session itself is an HttpOnly cookie.
let csrfToken = null
export function setCsrfToken(token) { csrfToken = token || null }
export function getCsrfToken() { return csrfToken }

async function request(method, path, body, signal) {
  let res
  const headers = { 'X-AegisTwin-Client': 'dashboard', ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) }
  if (method !== 'GET' && csrfToken) headers['X-AegisTwin-CSRF'] = csrfToken
  try {
    res = await fetch(`${BASE}${path}`, {
      method,
      credentials: 'same-origin',
      // X-AegisTwin-Client is required by the backend for state-changing calls. Any bearer token is added by the Vite
      // dev proxy from AEGIS_API_TOKEN, so it never ships in the browser bundle.
      headers,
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
const wf = (id) => `/api/workflows/${encodeURIComponent(id)}`

// The four canonical scenarios run only through the universal workflow; incident ids never reach the UI.
export const api = {
  // Authoritative lab context (one coherent snapshot: mode, health, active workflow/run/scenario, revisions, session)
  labContext: (signal) => request('GET', '/api/lab/context', undefined, signal),
  authSession: (signal) => request('GET', '/api/auth/session', undefined, signal),
  login: (operatorName, secret) => request('POST', '/api/auth/login', { operator_name: operatorName, secret }),
  logout: () => request('POST', '/api/auth/logout', {}),

  status: (signal) => request('GET', '/api/status', undefined, signal),
  environment: (signal) => request('GET', '/api/environment', undefined, signal),
  refreshEnvironment: () => request('POST', '/api/environment/refresh'),
  events: (params = {}, signal) => request('GET', `/api/events?${qs(params)}`, undefined, signal),
  threatRules: (signal) => request('GET', '/api/threat-rules', undefined, signal),
  ruleSuggestions: (signal) => request('GET', '/api/threat-rules/suggestions', undefined, signal),
  metrics: (signal) => request('GET', '/api/metrics', undefined, signal),
  monitoringHealth: (signal) => request('GET', '/api/monitoring/health', undefined, signal),
  evaluationCsvUrl: () => `${BASE}/api/metrics/evaluation.csv`,

  // Lab reset / baseline reverification
  resetPreview: (body) => request('POST', '/api/lab/reset/preview', body || {}),
  reset: (body) => request('POST', '/api/lab/reset', body),
  resetStatus: (id, signal) => request('GET', `/api/lab/reset/${encodeURIComponent(id)}`, undefined, signal),
  baselineReverify: (reason) => request('POST', '/api/lab/baseline/reverify', { reason: reason || 'operator_requested' }),

  // Universal workflow
  workflowPreview: (id, body) => request('POST', `${sc(id)}/workflow/preview`, body || {}),
  workflowStart: (id, body) => request('POST', `${sc(id)}/workflow/start`, body),
  workflow: (id, signal) => request('GET', wf(id), undefined, signal),
  workflows: (scenarioId, signal) => request('GET', `/api/workflows?${qs({ scenario_id: scenarioId })}`, undefined, signal),
  authorizeWorkflow: (id, body) => request('POST', `${wf(id)}/authorize`, body),
  cancelWorkflow: (id, reason) => request('POST', `${wf(id)}/cancel`, { reason: reason || 'operator_cancelled' }),
  workflowReport: (id, signal) => request('GET', `${wf(id)}/report`, undefined, signal),
  workflowReportHtmlUrl: (id) => `${BASE}${wf(id)}/report?format=html`,
  retryWorkflowReport: (id) => request('POST', `${wf(id)}/report/retry`, {}),

  // Read-only scenario views (run_id selects a historical run; omitted = the scenario's current run)
  scenarios: (signal) => request('GET', '/api/scenarios', undefined, signal),
  workspace: (id, runId, signal) => request('GET', `${sc(id)}/workspace?${qs({ run_id: runId })}`, undefined, signal),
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
  previewLiveScope: (id) => request('POST', `${sc(id)}/live-scope-preview`),

  // Rollback is a recovery action (LabController ownership + operator auth), distinct from Reset
  rollbackPreview: (id, runId) => request('POST', `${sc(id)}/rollback/preview`, { run_id: runId }),
  rollback: (id, body) => request('POST', `${sc(id)}/rollback`, body),
}
