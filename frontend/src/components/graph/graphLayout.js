// Deterministic layered layout for the Firebase Spark Security Digital Twin.
// Positions are computed from the union of compared snapshots so identical nodes stay aligned.
export const LAYER = {
  FIREBASE_PROJECT: 0,
  BUSINESS_SERVICE: 0,
  APPLICATION_SERVICE: 0,
  EXTERNAL: 0,
  EXTERNAL_PRINCIPAL: 0,
  FIREBASE_USER: 0,
  SERVICE_ACCOUNT: 0,
  ROLE: 1,
  ENTITLEMENT: 1,
  AUTH_SESSION: 1,
  IMPERSONATION_SESSION: 1,
  LOCAL_DOCUMENT_SERVICE: 2,
  CLOUD_RUN_SERVICE: 2,
  FIRESTORE_COLLECTION: 3,
  FIRESTORE_DATABASE: 3,
  GCS_BUCKET: 3,
  FIRESTORE_DOCUMENT: 4,
}
export const LAYER_NAMES = ['Identities & Services', 'Roles, Entitlements & Sessions', 'Local Service', 'Collections', 'Documents']
export const COL_W = 240
export const ROW_H = 72
const TYPE_ORDER = [
  'FIREBASE_PROJECT',
  'BUSINESS_SERVICE',
  'APPLICATION_SERVICE',
  'EXTERNAL',
  'EXTERNAL_PRINCIPAL',
  'FIREBASE_USER',
  'SERVICE_ACCOUNT',
  'ROLE',
  'ENTITLEMENT',
  'AUTH_SESSION',
  'IMPERSONATION_SESSION',
  'LOCAL_DOCUMENT_SERVICE',
  'CLOUD_RUN_SERVICE',
  'FIRESTORE_COLLECTION',
  'FIRESTORE_DATABASE',
  'GCS_BUCKET',
  'FIRESTORE_DOCUMENT',
]

export function layerOf(type) {
  return LAYER[type] ?? 4
}

export function layeredPositions(nodes) {
  const byLayer = {}
  const sorted = [...nodes].sort((a, b) => {
    const ta = TYPE_ORDER.indexOf(a.data.type)
    const tb = TYPE_ORDER.indexOf(b.data.type)
    return ta - tb || String(a.data.id).localeCompare(String(b.data.id))
  })
  for (const n of sorted) (byLayer[layerOf(n.data.type)] ||= []).push(n.data.id)
  const pos = {}
  for (const [layer, ids] of Object.entries(byLayer)) {
    const top = -((ids.length - 1) * ROW_H) / 2
    ids.forEach((id, i) => { pos[id] = { x: Number(layer) * COL_W, y: top + i * ROW_H } })
  }
  return pos
}

export function canonicalPositions(graphs) {
  const seen = new Map()
  for (const g of graphs) for (const n of g?.nodes || []) if (!seen.has(n.data.id)) seen.set(n.data.id, n)
  return layeredPositions([...seen.values()])
}
