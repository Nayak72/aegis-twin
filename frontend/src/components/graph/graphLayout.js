// Deterministic layered layout: services / service accounts -> impersonation sessions -> Cloud Run -> data stores.
// Positions are computed from the full (unfiltered) snapshot so before/after canvases place shared nodes identically.
export const LAYER = {
  APPLICATION_SERVICE: 0,
  EXTERNAL_PRINCIPAL: 0,
  SERVICE_ACCOUNT: 0,
  IMPERSONATION_SESSION: 1,
  CLOUD_RUN_SERVICE: 2,
  GCS_BUCKET: 3,
  FIRESTORE_DATABASE: 3,
}
export const LAYER_NAMES = ['Services & identities', 'Impersonation', 'Cloud Run', 'Data']
export const COL_W = 250
export const ROW_H = 74
const TYPE_ORDER = [
  'APPLICATION_SERVICE',
  'EXTERNAL_PRINCIPAL',
  'SERVICE_ACCOUNT',
  'IMPERSONATION_SESSION',
  'CLOUD_RUN_SERVICE',
  'GCS_BUCKET',
  'FIRESTORE_DATABASE',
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

// One canonical position map for every compared canvas: computed from the union of all compared snapshots.
export function canonicalPositions(graphs) {
  const seen = new Map()
  for (const g of graphs) for (const n of g?.nodes || []) if (!seen.has(n.data.id)) seen.set(n.data.id, n)
  return layeredPositions([...seen.values()])
}
