// Incremental Cytoscape updates: diff the displayed elements against the next snapshot and apply in one batch,
// keeping existing nodes where they are (viewport and positions survive polling and stage switches).
import { DEPENDENCY_TYPES } from './graphStyles'
import { layeredPositions } from './graphLayout'

const STRUCTURAL = new Set(['id', 'source', 'target'])

export const isChanged = (d) => !!d.tombstone || (d.diff && d.diff !== 'unchanged') || (d.change_type && d.change_type !== 'UNCHANGED')
export const hasDiff = (graph) => !!graph?.edges?.some((e) => e.data.diff !== undefined)

export function filterGraph(graph, { hiddenTypes = [], hideServiceEdges = false, view = 'full', showDependencies = true, showBlocked = true, keep = [] } = {}) {
  if (!graph) return { nodes: [], edges: [] }
  const keepSet = new Set(keep)
  let edges = graph.edges.filter((e) => {
    const d = e.data
    if (!showDependencies && DEPENDENCY_TYPES.has(d.type)) return false
    if (hideServiceEdges && d.type === 'REQUIRES') return false
    if (!showBlocked && d.tombstone) return false
    if (view === 'attack') return d.on_path || keepSet.has(d.id) || (showBlocked && d.tombstone && d.attack_edge)
    if (view === 'changed') return isChanged(d) || keepSet.has(d.id)
    return true
  })
  let nodes = graph.nodes.filter((n) => !hiddenTypes.includes(n.data.type) && (showBlocked || !n.data.tombstone))
  if (view === 'attack' || view === 'changed') {
    const used = new Set(edges.flatMap((e) => [e.data.source, e.data.target]))
    nodes = nodes.filter((n) => used.has(n.data.id) || keepSet.has(n.data.id) || (view === 'attack'
      ? n.data.compromised || n.data.exposed || n.data.on_path : n.data.diff === 'changed' || n.data.diff === 'added' || n.data.diff === 'removed'))
  }
  const ids = new Set(nodes.map((n) => n.data.id))
  edges = edges.filter((e) => ids.has(e.data.source) && ids.has(e.data.target))
  return { nodes, edges }
}

export function planUpdate(currentData, next) {
  // currentData: Map id -> data currently displayed. next: { nodes, edges } (cytoscape JSON).
  const nextEls = [...next.nodes.map((n) => ({ group: 'nodes', data: n.data })), ...next.edges.map((e) => ({ group: 'edges', data: e.data }))]
  const nextIds = new Set(nextEls.map((e) => e.data.id))
  const toRemove = [...currentData.keys()].filter((id) => !nextIds.has(id))
  const toAdd = []
  const toUpdate = []
  for (const el of nextEls) {
    const cur = currentData.get(el.data.id)
    if (!cur) { toAdd.push(el); continue }
    if (el.group === 'edges' && (cur.source !== el.data.source || cur.target !== el.data.target)) {
      toRemove.push(el.data.id); toAdd.push(el); continue
    }
    const patch = {}
    let changed = false
    for (const [k, v] of Object.entries(el.data)) {
      if (STRUCTURAL.has(k)) continue
      if (JSON.stringify(cur[k]) !== JSON.stringify(v)) { patch[k] = v; changed = true }
    }
    for (const k of Object.keys(cur)) if (!STRUCTURAL.has(k) && !(k in el.data)) { patch[k] = null; changed = true }
    if (changed) toUpdate.push({ id: el.data.id, patch })
  }
  return { toAdd, toRemove, toUpdate }
}

export function applyUpdate(cy, next, positions) {
  const current = new Map()
  cy.elements().forEach((el) => current.set(el.id(), el.data()))
  const plan = planUpdate(current, next)
  if (!plan.toAdd.length && !plan.toRemove.length && !plan.toUpdate.length) return plan
  const pos = positions || layeredPositions(next.nodes)
  cy.batch(() => {
    if (plan.toRemove.length) cy.remove(plan.toRemove.map((id) => cy.getElementById(id)).reduce((a, b) => a.union(b), cy.collection()))
    const addNodes = plan.toAdd.filter((e) => e.group === 'nodes').map((e) => ({ ...e, position: { ...(pos[e.data.id] || { x: 0, y: 0 }) } }))
    const addEdges = plan.toAdd.filter((e) => e.group === 'edges')
    if (addNodes.length) cy.add(addNodes)
    if (addEdges.length) cy.add(addEdges)
    for (const { id, patch } of plan.toUpdate) cy.getElementById(id).data(patch)
  })
  return plan
}
