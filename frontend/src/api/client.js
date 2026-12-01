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

async function request(method, path, body) {
  let res
  try {
    res = await fetch(`${BASE}${path}`, {
      method,
      // Custom header required by the backend for state-changing calls (CSRF guard). Any bearer token is added by the
      // Vite dev proxy from the AEGIS_API_TOKEN environment variable, so it never ships in the browser bundle.
      headers: { 'X-AegisTwin-Client': 'dashboard', ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    })
  } catch (e) {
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

export const api = {
  status: () => request('GET', '/api/status'),
  environment: () => request('GET', '/api/environment'),
  refreshEnvironment: () => request('POST', '/api/environment/refresh'),
  twin: (incidentId, view) => request('GET', `/api/twin${incidentId ? `?incident_id=${incidentId}&view=${view || 'attack'}` : ''}`),
  events: (params = {}) => request('GET', `/api/events?${new URLSearchParams(Object.entries(params).filter(([, v]) => v))}`),
  replay: (dataset) => request('POST', '/api/events/replay', { dataset }),
  incidents: (params = {}) => request('GET', `/api/incidents?${new URLSearchParams(Object.entries(params).filter(([, v]) => v))}`),
  incident: (id) => request('GET', `/api/incidents/${id}`),
  feedback: (id, body) => request('POST', `/api/incidents/${id}/feedback`, body),
  ruleSuggestions: () => request('GET', '/api/threat-rules/suggestions'),
  closeIncident: (id) => request('POST', `/api/incidents/${id}/close`),
  threatRules: () => request('GET', '/api/threat-rules'),
  scenarios: () => request('GET', '/api/scenarios'),
  previewScenario: (id) => request('POST', `/api/scenarios/${id}/preview`),
  runScenario: (id, body) => request('POST', `/api/scenarios/${id}/run`, body || {}),
  analyze: (id) => request('POST', `/api/incidents/${id}/analyze`),
  simulate: (id) => request('POST', `/api/incidents/${id}/simulate`),
  strategies: (id) => request('GET', `/api/incidents/${id}/strategies`),
  approve: (id, body) => request('POST', `/api/incidents/${id}/approve`, body),
  remediate: (id, body) => request('POST', `/api/incidents/${id}/remediate`, body),
  verify: (id, body) => request('POST', `/api/incidents/${id}/verify`, body || {}),
  rollback: (id, body) => request('POST', `/api/incidents/${id}/rollback`, body),
  report: (id) => request('GET', `/api/incidents/${id}/report`),
  reportHtmlUrl: (id) => `${BASE}/api/incidents/${id}/report?format=html`,
  evaluationCsvUrl: () => `${BASE}/api/metrics/evaluation.csv`,
  metrics: () => request('GET', '/api/metrics'),
  monitoringHealth: () => request('GET', '/api/monitoring/health'),
  resetPreview: (body) => request('POST', '/api/lab/reset/preview', body || {}),
  reset: (body) => request('POST', '/api/lab/reset', body),
}
