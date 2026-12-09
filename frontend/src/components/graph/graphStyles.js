// Cytoscape styles derived from Obsidian CSS tokens. State is encoded by outline style, line style, arrow shape and
// label markers as well as colour, so nothing depends on colour alone.
const FALLBACK = {
  '--graph-background': '#101114', '--graph-edge': '#555965', '--graph-attack': '#e06c75', '--graph-blocked': '#68b99a',
  '--graph-unknown': '#d6a85f', '--surface-secondary': '#191a1f', '--surface-raised': '#202127', '--border-strong': '#3b3d46',
  '--border-default': '#292b32', '--text-primary': '#f2f2f3', '--text-secondary': '#b3b5bf', '--text-tertiary': '#9395a1',
  '--accent': '#8582e8', '--danger': '#e06c75', '--warning': '#d6a85f', '--success': '#68b99a', '--information': '#7c9ac9',
}
export function tokens() {
  const cs = typeof window !== 'undefined' && window.getComputedStyle ? window.getComputedStyle(document.documentElement) : null
  const out = {}
  for (const [k, v] of Object.entries(FALLBACK)) out[k] = (cs?.getPropertyValue(k) || '').trim() || v
  return out
}

export const TYPE_LABEL = {
  IAM_USER: 'IAM user', IAM_ROLE: 'IAM role', ROLE_SESSION: 'Role session', S3_BUCKET: 'S3 bucket', DYNAMODB_TABLE: 'DynamoDB table',
  LAMBDA_FUNCTION: 'Lambda function', APPLICATION_SERVICE: 'Application service', EXTERNAL_PRINCIPAL: 'External principal',
}
export const EDGE_LABEL = { CAN_READ: 'Can read', CAN_INVOKE: 'Can invoke', CAN_ASSUME: 'Can assume', EXPOSES_DATA: 'Exposes data', RUNS_AS: 'Runs as', REQUIRES: 'Requires' }
export const DEPENDENCY_TYPES = new Set(['RUNS_AS', 'REQUIRES'])
export const SERVICE_MARK = { operational: '✓', degraded: '◐', unavailable: '✕', stopped: '■', unknown: '?' }

// Single-colour line icons (stroke = secondary text token) rendered as data-URI backgrounds.
const ICON_PATHS = {
  IAM_USER: '<circle cx="12" cy="8" r="3.5"/><path d="M5 20c.8-3.6 3.6-5.5 7-5.5s6.2 1.9 7 5.5"/>',
  IAM_ROLE: '<path d="M12 3 4.5 7v5c0 4.2 3.1 7.6 7.5 9 4.4-1.4 7.5-4.8 7.5-9V7z"/><circle cx="12" cy="11" r="2.2"/><path d="M12 13.2V16"/>',
  ROLE_SESSION: '<circle cx="12" cy="12" r="8"/><path d="M12 7.5V12l3 2"/>',
  S3_BUCKET: '<ellipse cx="12" cy="6" rx="7.5" ry="2.6"/><path d="M4.5 6l1.6 12.2c.2 1.5 2.9 2.6 5.9 2.6s5.7-1.1 5.9-2.6L19.5 6"/>',
  DYNAMODB_TABLE: '<rect x="4" y="4.5" width="16" height="15" rx="1.5"/><path d="M4 9.5h16M4 14.5h16M10 4.5v15"/>',
  LAMBDA_FUNCTION: '<path d="M6 20 11.2 9.5 9 4.5H6.5M11.2 9.5 15.5 20H19"/>',
  APPLICATION_SERVICE: '<rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M9 20h6M12 16v4"/>',
  EXTERNAL_PRINCIPAL: '<circle cx="12" cy="12" r="8"/><path d="M4 12h16M12 4c2.4 2.3 3.5 5 3.5 8s-1.1 5.7-3.5 8c-2.4-2.3-3.5-5-3.5-8S9.6 6.3 12 4z"/>',
}
const iconCache = {}
export function iconUri(type, stroke) {
  const key = `${type}|${stroke}`
  if (!iconCache[key]) {
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="${stroke}" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">${ICON_PATHS[type] || ICON_PATHS.APPLICATION_SERVICE}</svg>`
    iconCache[key] = `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`
  }
  return iconCache[key]
}

// Display name: drop the common lab prefix (the full name stays in the inspector).
export function displayName(label = '') {
  return String(label).replace(/^aegistwin-lab-/, '').replace(/^aegistwin-/, '')
}

export function nodeLabel(d) {
  const marks = []
  if (d.compromised) marks.push('⚑')
  if (d.exposed) marks.push('⚠')
  if (d.type === 'APPLICATION_SERVICE' && d.status) marks.push(SERVICE_MARK[d.status] || '?')
  if (d.diff === 'added') marks.push('+')
  if (d.diff === 'removed') marks.push('−')
  const name = `${marks.length ? `${marks.join(' ')} ` : ''}${displayName(d.label)}`
  const sub = d.type === 'APPLICATION_SERVICE' && d.status ? `Service · ${d.status}` : (d.status === 'credential_inactive' ? 'IAM user · key disabled'
    : d.status === 'expired' ? 'Session · expired' : TYPE_LABEL[d.type] || d.type)
  return `${name}\n${sub}`
}

export function buildStyles() {
  const t = tokens()
  return [
    { selector: 'node', style: {
      shape: 'round-rectangle', width: 184, height: 46, 'corner-radius': 6,
      'background-color': t['--surface-secondary'], 'border-width': 1, 'border-color': t['--border-strong'],
      'background-image': (n) => iconUri(n.data('type'), t['--text-secondary']), 'background-width': 16, 'background-height': 16,
      'background-position-x': 12, 'background-position-y': '50%', 'background-clip': 'none', 'background-image-containment': 'over',
      label: (n) => nodeLabel(n.data()), color: t['--text-primary'], 'font-size': 10.5, 'font-family': '"Inter Variable", Inter, "Segoe UI", system-ui, sans-serif',
      'text-valign': 'center', 'text-halign': 'center', 'text-justification': 'left', 'text-wrap': 'wrap', 'text-max-width': 140,
      'text-margin-x': 12, 'line-height': 1.35, 'min-zoomed-font-size': 6,
    } },
    { selector: 'node[type = "ROLE_SESSION"]', style: { 'border-style': 'dashed' } },
    { selector: 'node[type = "EXTERNAL_PRINCIPAL"]', style: { 'border-color': t['--danger'], 'border-style': 'dashed' } },
    { selector: 'node[?protected]', style: { 'border-style': 'double', 'border-width': 3 } },
    { selector: 'node[status = "credential_inactive"], node[status = "expired"], node[status = "stopped"]', style: { opacity: 0.55, 'border-style': 'dotted' } },
    { selector: 'node[status = "unavailable"]', style: { 'border-color': t['--danger'], 'border-width': 1.5, 'border-style': 'dashed', color: t['--text-secondary'] } },
    { selector: 'node[status = "degraded"], node[status = "unknown"][type = "APPLICATION_SERVICE"]', style: { 'border-color': t['--warning'], 'border-style': 'dashed', 'border-width': 1.5 } },
    { selector: 'node[?compromised]', style: { 'border-color': t['--danger'], 'border-width': 2 } },
    { selector: 'node[?exposed]', style: { 'border-color': t['--danger'], 'border-width': 2, 'border-style': 'double' } },
    { selector: 'node[diff = "changed"]', style: { 'background-color': t['--surface-raised'] } },
    { selector: 'node[?tombstone]', style: { opacity: 0.4, 'border-style': 'dotted' } },
    { selector: 'edge', style: {
      width: 1.2, 'line-color': t['--graph-edge'], 'target-arrow-color': t['--graph-edge'], 'target-arrow-shape': 'triangle', 'arrow-scale': 0.75,
      'curve-style': 'bezier', 'control-point-step-size': 28, opacity: 0.9,
    } },
    { selector: 'edge[type = "CAN_ASSUME"]', style: { 'line-style': 'dashed', 'line-dash-pattern': [6, 3] } },
    { selector: 'edge[type = "EXPOSES_DATA"]', style: { 'line-style': 'dashed', 'line-dash-pattern': [2, 3] } },
    { selector: 'edge[type = "RUNS_AS"], edge[type = "REQUIRES"]', style: { width: 0.8, opacity: 0.45, 'target-arrow-shape': 'vee', 'line-style': 'dotted' } },
    { selector: 'edge[status = "unknown"]', style: { 'line-color': t['--graph-unknown'], 'target-arrow-color': t['--graph-unknown'], 'line-style': 'dashed', 'target-arrow-shape': 'diamond',
      label: 'unknown', 'font-size': 8.5, color: t['--graph-unknown'], 'text-background-color': t['--graph-background'], 'text-background-opacity': 1, 'text-background-padding': 2 } },
    { selector: 'edge[?on_path]', style: { 'line-color': t['--graph-attack'], 'target-arrow-color': t['--graph-attack'], width: 2.2, opacity: 1, 'z-index': 10 } },
    { selector: 'edge[diff = "added"]', style: { width: 2, 'line-color': t['--warning'], 'target-arrow-color': t['--warning'], label: '+ added', 'font-size': 8.5, color: t['--warning'],
      'text-background-color': t['--graph-background'], 'text-background-opacity': 1, 'text-background-padding': 2 } },
    { selector: 'edge[?tombstone]', style: { 'line-style': 'dashed', 'line-dash-pattern': [3, 4], 'line-color': t['--graph-blocked'], 'target-arrow-shape': 'tee',
      'target-arrow-color': t['--graph-blocked'], opacity: 0.85, width: 1.4, label: '✕ blocked', 'font-size': 8.5, color: t['--graph-blocked'],
      'text-background-color': t['--graph-background'], 'text-background-opacity': 1, 'text-background-padding': 2 } },
    // Tombstones by established cause: green = restriction established, grey = removed but not attributed/verified,
    // amber = unknown (incomplete discovery, unknown authorization, unconfirmed absence).
    { selector: 'edge[?tombstone][change_type = "REMOVED"], edge[?tombstone][change_type = "PERMISSION_CHANGED"], edge[?tombstone][change_type = "SESSION_EXPIRED"]', style: {
      'line-color': t['--text-tertiary'], 'target-arrow-color': t['--text-tertiary'], color: t['--text-tertiary'], label: '− removed' } },
    { selector: 'edge[?tombstone][change_type = "UNKNOWN"], edge[?tombstone][change_type = "RESOURCE_UNAVAILABLE"]', style: {
      'line-color': t['--graph-unknown'], 'target-arrow-color': t['--graph-unknown'], color: t['--graph-unknown'], label: '? unknown' } },
    { selector: 'edge[?tombstone][change_type = "BLOCKED"][evidence_quality = "predicted"]', style: { label: '✕ blocked (predicted)' } },
    { selector: 'node[exposure_state = "UNKNOWN"]', style: { 'border-color': t['--warning'], 'border-style': 'dashed', 'border-width': 2 } },
    { selector: 'node[exposure_state = "REACHABLE"]', style: { 'border-color': t['--danger'], 'border-width': 2 } },
    { selector: '.dim', style: { opacity: 0.14 } },
    { selector: 'node.hl', style: { 'border-color': t['--accent'], 'border-width': 2 } },
    { selector: 'edge.hl', style: { width: 2.6, 'z-index': 20, opacity: 1 } },
    { selector: 'node:selected', style: { 'border-color': t['--accent'], 'border-width': 2, 'background-color': t['--surface-raised'], 'overlay-opacity': 0 } },
    { selector: 'edge:selected', style: { 'line-color': t['--accent'], 'target-arrow-color': t['--accent'], width: 2.4, 'overlay-opacity': 0 } },
    { selector: 'node:active, edge:active', style: { 'overlay-opacity': 0 } },
  ]
}
