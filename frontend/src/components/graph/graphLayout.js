// Deterministic layered layout: services / identities -> roles / sessions -> Lambda -> data stores.
// Positions are computed from the full (unfiltered) snapshot so before/after canvases place shared nodes identically.
export const LAYER = {
  APPLICATION_SERVICE: 0, EXTERNAL_PRINCIPAL: 0, IAM_USER: 0,
  IAM_ROLE: 1, ROLE_SESSION: 1,
  LAMBDA_FUNCTION: 2,
  S3_BUCKET: 3, DYNAMODB_TABLE: 3,
}
export const LAYER_NAMES = ['Services & identities', 'Roles & sessions', 'Lambda', 'Data']
export const COL_W = 250
export const ROW_H = 74
const TYPE_ORDER = ['APPLICATION_SERVICE', 'EXTERNAL_PRINCIPAL', 'IAM_USER', 'IAM_ROLE', 'ROLE_SESSION', 'LAMBDA_FUNCTION', 'S3_BUCKET', 'DYNAMODB_TABLE']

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

// One canonical position map for every compared canvas: computed from the union of all compared snapshots, so a shared
// node sits in the same place in Before, Predicted and Actual even when membership differs between them.
export function canonicalPositions(graphs) {
  const seen = new Map()
  for (const g of graphs) for (const n of g?.nodes || []) if (!seen.has(n.data.id)) seen.set(n.data.id, n)
  return layeredPositions([...seen.values()])
}
