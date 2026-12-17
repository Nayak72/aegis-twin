// Presentation helpers for the four canonical Firebase Spark scenarios.
export const SHORT_TITLES = {
  excessive_firestore_access: 'Excessive Firestore permissions',
  risky_privileged_session: 'Privileged claim & stale session',
  unauthorized_document_invocation: 'Unauthorized Document Service invoke',
  abnormal_data_collection: 'Abnormal data collection',
}
export const shortTitle = (s) => (s ? SHORT_TITLES[s.id] || s.title : '')
export const scenarioNumber = (s) => (s ? String(s.number).padStart(2, '0') : '--')

const TYPE_SERVICE = {
  FIRESTORE_COLLECTION: 'Cloud Firestore',
  LOCAL_DOCUMENT_SERVICE: 'Document Service (Local)',
}
const CALL_SERVICE = {
  firestore_get_document: ['Cloud Firestore', 'Security Rules'],
  sign_in_and_retain_token: ['Firebase Auth'],
  firestore_get_with_retained_token: ['Cloud Firestore', 'Security Rules'],
  document_service_process: ['Document Service (Local)', 'Cloud Firestore'],
  document_service_process_burst: ['Document Service (Local)', 'Cloud Firestore'],
}

// Firebase Spark services involved, derived from controlled activity and critical target types.
export function scenarioServices(s, environment) {
  if (!s) return []
  const out = new Set(['Firebase Auth'])
  const acts = Array.isArray(s.controlled_activity) ? s.controlled_activity : []
  for (const a of acts) for (const svc of CALL_SERVICE[a.call] || []) out.add(svc)
  const resources = environment?.environment?.resources || []
  for (const t of s.critical_targets || []) {
    const r = resources.find((x) => x.id === t)
    if (r && TYPE_SERVICE[r.type]) out.add(TYPE_SERVICE[r.type])
  }
  return [...out]
}
