import cytoscape from 'cytoscape'
import { Maximize2, ZoomIn, ZoomOut } from 'lucide-react'
import { useEffect, useRef } from 'react'

export const NODE_COLORS = {
  IAM_USER: '#3B82F6', IAM_ROLE: '#A855F7', ROLE_SESSION: '#A855F7', S3_BUCKET: '#22C55E',
  DYNAMODB_TABLE: '#F97316', LAMBDA_FUNCTION: '#06B6D4', APPLICATION_SERVICE: '#64748B', EXTERNAL_PRINCIPAL: '#F43F5E',
}
const SHAPES = {
  IAM_USER: 'ellipse', IAM_ROLE: 'round-hexagon', ROLE_SESSION: 'ellipse', S3_BUCKET: 'barrel',
  DYNAMODB_TABLE: 'round-rectangle', LAMBDA_FUNCTION: 'diamond', APPLICATION_SERVICE: 'round-tag', EXTERNAL_PRINCIPAL: 'star',
}
const COLUMN = { EXTERNAL_PRINCIPAL: 0, APPLICATION_SERVICE: 0, IAM_USER: 1, ROLE_SESSION: 1, IAM_ROLE: 2, LAMBDA_FUNCTION: 2, S3_BUCKET: 3, DYNAMODB_TABLE: 3 }
export const EDGE_COLORS = {
  CAN_READ: '#64748B', CAN_INVOKE: '#06B6D4', CAN_ASSUME: '#A855F7', EXPOSES_DATA: '#0EA5E9', RUNS_AS: '#475569', REQUIRES: '#334155',
}

function layout(nodes) {
  // Deterministic layered layout: services | users & sessions | roles & lambda | data stores.
  const cols = {}
  const sorted = [...nodes].sort((a, b) => a.data.type.localeCompare(b.data.type) || a.data.id.localeCompare(b.data.id))
  const pos = {}
  for (const n of sorted) {
    const c = COLUMN[n.data.type] ?? 4
    cols[c] = (cols[c] || 0) + 1
    pos[n.data.id] = { x: c * 260, y: cols[c] * 110 }
  }
  for (const c of Object.keys(cols)) {
    const offset = ((cols[c] + 1) * 110) / 2
    for (const n of sorted) if ((COLUMN[n.data.type] ?? 4) === Number(c)) pos[n.data.id].y -= offset
  }
  return pos
}

export default function CloudGraph({ graph, hiddenTypes = [], showAttackPaths = true, hideServiceEdges = false, onSelect, height = 520 }) {
  const ref = useRef(null)
  const cyRef = useRef(null)

  useEffect(() => {
    if (!ref.current || !graph) return undefined
    const nodes = graph.nodes.filter((n) => !hiddenTypes.includes(n.data.type))
    const ids = new Set(nodes.map((n) => n.data.id))
    const edges = graph.edges.filter((e) => ids.has(e.data.source) && ids.has(e.data.target) &&
      !(hideServiceEdges && (e.data.type === 'REQUIRES')))
    const positions = layout(nodes)
    const cy = cytoscape({
      container: ref.current,
      elements: [...nodes.map((n) => ({ ...n, position: positions[n.data.id] })), ...edges],
      layout: { name: 'preset', padding: 30 },
      wheelSensitivity: 0.25,
      style: [
        { selector: 'node', style: {
          'background-color': (n) => NODE_COLORS[n.data('type')] || '#94A3B8', shape: (n) => SHAPES[n.data('type')] || 'ellipse',
          label: 'data(label)', color: '#E2E8F0', 'font-size': 10, 'text-valign': 'bottom', 'text-margin-y': 6,
          'text-wrap': 'wrap', 'text-max-width': 150, width: 34, height: 34, 'border-width': 2, 'border-color': '#0B1120',
          'text-background-color': '#0B1120', 'text-background-opacity': 0.7, 'text-background-padding': 2 } },
        { selector: 'node[type = "ROLE_SESSION"]', style: { 'border-style': 'dashed', 'border-color': '#E9D5FF', 'background-opacity': 0.6 } },
        { selector: 'node[?protected]', style: { 'border-color': '#94A3B8', 'border-style': 'double', 'border-width': 4 } },
        { selector: 'node[status = "credential_inactive"], node[status = "expired"], node[status = "stopped"]', style: { opacity: 0.45 } },
        { selector: 'node[?compromised]', style: { 'border-color': '#EF4444', 'border-width': 4, 'background-color': '#B91C1C' } },
        { selector: 'node[?exposed]', style: { 'border-color': '#EF4444', 'border-width': 5, 'border-style': 'solid' } },
        { selector: 'edge', style: {
          width: 1.5, 'line-color': (e) => EDGE_COLORS[e.data('type')] || '#475569', 'target-arrow-color': (e) => EDGE_COLORS[e.data('type')] || '#475569',
          'target-arrow-shape': 'triangle', 'curve-style': 'bezier', 'arrow-scale': 0.8, opacity: 0.85 } },
        { selector: 'edge[type = "CAN_ASSUME"]', style: { 'line-style': 'dashed' } },
        { selector: 'edge[type = "EXPOSES_DATA"]', style: { 'line-style': 'dotted', width: 2 } },
        { selector: 'edge[type = "REQUIRES"], edge[type = "RUNS_AS"]', style: { 'line-style': 'dotted', width: 1, opacity: 0.5 } },
        { selector: 'edge[status = "unknown"]', style: { 'line-color': '#F59E0B', 'target-arrow-color': '#F59E0B' } },
        ...(showAttackPaths ? [{ selector: 'edge[?on_path]', style: { 'line-color': '#EF4444', 'target-arrow-color': '#EF4444', width: 3.5, opacity: 1, 'z-index': 10 } }] : []),
        { selector: ':selected', style: { 'overlay-color': '#6366F1', 'overlay-opacity': 0.25, 'overlay-padding': 6 } },
      ],
    })
    cy.on('tap', 'node, edge', (evt) => onSelect?.({ group: evt.target.group(), data: evt.target.data() }))
    cy.on('tap', (evt) => { if (evt.target === cy) onSelect?.(null) })
    cy.fit(undefined, 30)
    cyRef.current = cy
    // Re-fit once the container has its final size (cards / grids may lay out after mount).
    const ro = new ResizeObserver(() => { cy.resize(); cy.fit(undefined, 30) })
    ro.observe(ref.current)
    return () => { ro.disconnect(); cy.destroy() }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graph, hiddenTypes.join(','), showAttackPaths, hideServiceEdges])

  const zoom = (f) => { const cy = cyRef.current; if (cy) cy.zoom({ level: cy.zoom() * f, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } }) }
  return (
    <div className="relative rounded-lg border border-line bg-base" style={{ height }}>
      <div ref={ref} style={{ width: "100%", height: "100%" }} aria-label="Cloud security graph" />
      <div className="absolute right-2 top-2 flex flex-col gap-1">
        {[[ZoomIn, () => zoom(1.25), 'Zoom in'], [ZoomOut, () => zoom(0.8), 'Zoom out'], [Maximize2, () => cyRef.current?.fit(undefined, 30), 'Fit graph']].map(([Icon, fn, label]) => (
          <button key={label} onClick={fn} title={label} aria-label={label} className="p-1.5 rounded-md bg-card border border-line text-muted hover:text-fg"><Icon size={14} /></button>
        ))}
      </div>
    </div>
  )
}

export function GraphLegend() {
  const nodes = [['IAM user', 'IAM_USER'], ['IAM role', 'IAM_ROLE'], ['Role session', 'ROLE_SESSION'], ['S3 bucket', 'S3_BUCKET'],
    ['DynamoDB', 'DYNAMODB_TABLE'], ['Lambda', 'LAMBDA_FUNCTION'], ['App service', 'APPLICATION_SERVICE'], ['External / public', 'EXTERNAL_PRINCIPAL']]
  const edges = [['Can read', 'CAN_READ', 'solid'], ['Can invoke', 'CAN_INVOKE', 'solid'], ['Can assume', 'CAN_ASSUME', 'dashed'],
    ['Exposes data', 'EXPOSES_DATA', 'dotted'], ['Runs as / requires', 'RUNS_AS', 'dotted']]
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-1.5 text-[11px] text-muted">
      {nodes.map(([l, t]) => <span key={t} className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full" style={{ background: NODE_COLORS[t] }} />{l}</span>)}
      {edges.map(([l, t, s]) => <span key={t} className="flex items-center gap-1.5"><span className="w-5" style={{ borderTop: `2px ${s} ${EDGE_COLORS[t]}` }} />{l}</span>)}
      <span className="flex items-center gap-1.5"><span className="w-5" style={{ borderTop: '3px solid #EF4444' }} />Attack path</span>
      <span className="flex items-center gap-1.5"><span className="w-5" style={{ borderTop: '2px solid #F59E0B' }} />Unknown authorization</span>
      <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded-full border-2 border-bad" />Compromised / exposed</span>
    </div>
  )
}
