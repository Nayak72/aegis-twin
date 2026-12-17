import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import { collapse, lineDiff } from '../components/containment/PolicyDiffViewer'
import GraphChangeSummary from '../components/graph/GraphChangeSummary'
import { filterGraph } from '../components/graph/graphUpdates'
import { ConfirmDialog, LifecycleStatus } from '../components/ui'

const n = (id, extra = {}) => ({ data: { id, label: id, type: 'SERVICE_ACCOUNT', ...extra } })
const e = (s, t, type, extra = {}) => ({ data: { id: `${s}|${type}|${t}`, source: s, target: t, type, ...extra } })

describe('policy diff', () => {
  it('marks removed and added lines and keeps unchanged context', () => {
    const d = lineDiff('a\nb\nc', 'a\nc\nd')
    expect(d.map((l) => l.t).join('')).toBe('=-=+')
  })
  it('collapses long unchanged runs', () => {
    const lines = Array.from({ length: 20 }, (_, i) => ({ t: '=', l: String(i) })).concat([{ t: '+', l: 'x' }])
    const c = collapse(lines, 2)
    expect(c[0]).toEqual({ t: '…', n: 18 })
    expect(c.filter((l) => l.t === '+')).toHaveLength(1)
  })
})

describe('graph filters', () => {
  const g = { nodes: [n('u', { compromised: true }), n('b'), n('s', { type: 'APPLICATION_SERVICE' })],
    edges: [e('u', 'b', 'CAN_READ', { on_path: true, attack_edge: true }), e('s', 'u', 'RUNS_AS'), e('u', 's', 'CAN_READ', { tombstone: true, attack_edge: true })] }
  it('attack-only view keeps path elements and blocked attack edges', () => {
    const f = filterGraph(g, { view: 'attack' })
    expect(f.edges.map((x) => x.data.type).sort()).toEqual(['CAN_READ', 'CAN_READ'])
    expect(f.nodes.map((x) => x.data.id).sort()).toEqual(['b', 's', 'u'])
  })
  it('hides dependencies and blocked relationships on request', () => {
    const f = filterGraph(g, { showDependencies: false, showBlocked: false })
    expect(f.edges.map((x) => x.data.id)).toEqual(['u|CAN_READ|b'])
  })
})

describe('change summary', () => {
  it('explains an unchanged topology instead of inventing differences', () => {
    const before = { nodes: [n('s', { type: 'APPLICATION_SERVICE', status: 'operational' })], edges: [] }
    const after = { nodes: [n('s', { type: 'APPLICATION_SERVICE', status: 'unavailable' })], edges: [] }
    render(<GraphChangeSummary before={before} after={after} diff={{ relationship_changes: [], service_changes: [{ id: 's', status_before: 'operational', status_after: 'unavailable' }] }} />)
    expect(screen.getByText(/authorization topology is unchanged/)).toBeInTheDocument()
    expect(screen.getByText(/operational → unavailable/)).toBeInTheDocument()
  })
  it('shows the backend change type and reason', () => {
    const g = { nodes: [n('u'), n('b')], edges: [] }
    render(<GraphChangeSummary before={g} after={g} diff={{ service_changes: [], relationship_changes: [{ edge_id: 'u|CAN_READ|b', source: 'u', target: 'b',
      relationship_type: 'CAN_READ', change_type: 'BLOCKED', change_reason: 'explicit deny (containment policy)', attack_edge: true, traversable_before: true, traversable_after: false, evidence_quality: 'predicted' }] }} />)
    expect(screen.getByText('BLOCKED')).toBeInTheDocument()
    expect(screen.getByText(/explicit deny/)).toBeInTheDocument()
  })
})

describe('status and approval primitives', () => {
  it('never shows remediated as verified', () => {
    render(<LifecycleStatus status="REMEDIATED" />)
    expect(screen.getByText(/unverified/)).toBeInTheDocument()
  })
  it('requires name and acknowledgement before confirming', () => {
    const onConfirm = vi.fn()
    render(<ConfirmDialog open title="Approve" onConfirm={onConfirm} onCancel={() => {}}>body</ConfirmDialog>)
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeDisabled()
    expect(screen.getByRole('dialog')).toHaveAttribute('aria-modal', 'true')
  })
})

vi.mock('../context/AppContext', () => ({
  useApp: () => ({ scenarios: [1, 2, 3, 4].map((i) => ({ id: `s${i}`, number: i, title: `T${i}` })), selectScenario: vi.fn(), bump: vi.fn() }),
}))

describe('command palette', () => {
  it('offers navigation and read-only scenario selection only', async () => {
    const { default: CommandPalette } = await import('../components/layout/CommandPalette')
    render(<MemoryRouter><CommandPalette open onClose={() => {}} /></MemoryRouter>)
    const labels = screen.getAllByRole('option').map((o) => o.textContent)
    expect(labels.filter((l) => /^0\d/.test(l))).toHaveLength(4)
    expect(labels.filter((l) => l !== 'Remediation').some((l) => /remediat|reset|rollback|execute|approve|run scenario/i.test(l))).toBe(false)
  })
})
