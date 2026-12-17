// Presentation helpers for the four canonical GCP scenarios. Everything else comes from the backend registry.
export const SHORT_TITLES = {
  excessive_storage_access: 'Excessive Cloud Storage access',
  risky_service_account_impersonation: 'Risky SA impersonation',
  unauthorized_cloud_run_invocation: 'Unauthorized Cloud Run invoke',
  abnormal_data_collection: 'Abnormal data collection',
}
export const shortTitle = (s) => (s ? SHORT_TITLES[s.id] || s.title : '')
export const scenarioNumber = (s) => (s ? String(s.number).padStart(2, '0') : '--')

const TYPE_SERVICE = {
  GCS_BUCKET: 'Cloud Storage',
  FIRESTORE_DATABASE: 'Firestore',
  CLOUD_RUN_SERVICE: 'Cloud Run',
}
const CALL_SERVICE = {
  gcs_get_object: ['Cloud Storage'],
  impersonate_then_firestore_get: ['IAM Credentials', 'Firestore'],
  cloud_run_invoke: ['Cloud Run'],
}

// GCP services involved, derived from controlled activity and critical target types.
export function scenarioServices(s, environment) {
  if (!s) return []
  const out = new Set(['Cloud IAM'])
  const acts = Array.isArray(s.controlled_activity) ? s.controlled_activity : []
  for (const a of acts) for (const svc of CALL_SERVICE[a.call] || []) out.add(svc)
  const resources = environment?.environment?.resources || []
  for (const t of s.critical_targets || []) {
    const r = resources.find((x) => x.id === t)
    if (r && TYPE_SERVICE[r.type]) out.add(TYPE_SERVICE[r.type])
  }
  return [...out]
}
