import { describe, expect, it } from 'vitest'
import { layeredPositions, layerOf } from '../components/graph/graphLayout'
import { filterGraph, planUpdate } from '../components/graph/graphUpdates'
import { nodeLabel } from '../components/graph/graphStyles'
import { findElement } from '../components/graph/GraphInspector'
import { defaultStage, pathElementIds } from '../pages/CloudTwin'

const n = (id, type, extra = {}) => ({ data: { id, label: id, type, ...extra } })
const e = (s, t, type, extra = {}) => ({ data: { id: `${s}|${type}|${t}`, source: s, target: t, type, ...extra } })

describe('graph layout', () => {
  it('layers services/SAs -> impersonation -> Cloud Run -> data deterministically', () => {
    const nodes = [n('b', 'GCS_BUCKET'), n('fn', 'CLOUD_RUN_SERVICE'), n('s', 'IMPERSONATION_SESSION'), n('u', 'SERVICE_ACCOUNT'), n('svc', 'APPLICATION_SERVICE')]
    const p = layeredPositions(nodes)
    expect(p.u.x).toBe(0); expect(p.svc.x).toBe(0); expect(p.s.x).toBeGreaterThan(0)
    expect(p.fn.x).toBeGreaterThan(p.s.x); expect(p.b.x).toBeGreaterThan(p.fn.x)
    expect(layeredPositions([...nodes].reverse())).toEqual(p)
    expect(layerOf('IMPERSONATION_SESSION')).toBeGreaterThan(layerOf('SERVICE_ACCOUNT'))
  })
})

describe('incremental updates', () => {
  it('plans add/remove/update and clears stale data keys', () => {
    const cur = new Map([['a', { id: 'a', label: 'a', type: 'SERVICE_ACCOUNT', on_path: true }], ['x', { id: 'x' }]])
    const plan = planUpdate(cur, { nodes: [n('a', 'SERVICE_ACCOUNT'), n('b', 'GCS_BUCKET')], edges: [] })
    expect(plan.toAdd.map((x) => x.data.id)).toEqual(['b'])
    expect(plan.toRemove).toEqual(['x'])
    expect(plan.toUpdate).toEqual([{ id: 'a', patch: { on_path: null } }])
  })
  it('is a no-op for an identical snapshot', () => {
    const g = { nodes: [n('a', 'SERVICE_ACCOUNT')], edges: [] }
    const cur = new Map([['a', g.nodes[0].data]])
    expect(planUpdate(cur, g)).toEqual({ toAdd: [], toRemove: [], toUpdate: [] })
  })
  it('filters hidden types and their edges', () => {
    const g = { nodes: [n('s', 'APPLICATION_SERVICE'), n('u', 'SERVICE_ACCOUNT')], edges: [e('s', 'u', 'RUNS_AS')] }
    expect(filterGraph(g, { hiddenTypes: ['APPLICATION_SERVICE'] })).toEqual({ nodes: [g.nodes[1]], edges: [] })
  })
})

describe('non-colour encodings', () => {
  it('marks service status, compromise and diff in the label', () => {
    expect(nodeLabel({ label: 'Doc', type: 'APPLICATION_SERVICE', status: 'unavailable' })).toBe(`✕ Doc\nService · unavailable`)
    expect(nodeLabel({ label: 'aegistwin-lab-u', type: 'SERVICE_ACCOUNT', compromised: true, diff: 'added' })).toBe(`⚑ + u\nService account`)
  })
})

describe('inspector binding', () => {
  it('only resolves elements of the displayed snapshot', () => {
    const g = { nodes: [n('a', 'SERVICE_ACCOUNT')], edges: [] }
    expect(findElement(g, { group: 'nodes', id: 'a' }).id).toBe('a')
    expect(findElement(g, { group: 'nodes', id: 'gone' })).toBeNull()
    expect(findElement(null, { group: 'nodes', id: 'a' })).toBeNull()
  })
})

describe('paths and stages', () => {
  it('highlights exact typed edge ids of a path, never untyped pairs', () => {
    const ids = pathElementIds({ nodes: ['u', 's'], hops: [{ from: 'u', to: 's', edge_types: ['CAN_IMPERSONATE'] }] })
    expect(ids).toEqual(['u', 's', 'u|CAN_IMPERSONATE|s'])
  })
  it('defaults the Cloud Twin to Actual after remediation', () => {
    expect(defaultStage({ run: {}, status: 'VERIFIED', available_stages: ['baseline', 'attack', 'actual'] })).toBe('actual')
    expect(defaultStage({ run: null, status: 'READY' })).toBe('baseline')
    expect(defaultStage({ run: {}, status: 'ROLLED_BACK' })).toBe('rolled_back')
  })
  it('follows an available attack snapshot while evidence is pending', () => {
    expect(defaultStage({ active: true, run: {}, status: 'WAITING_FOR_EVIDENCE', available_stages: ['baseline'] })).toBe('baseline')
    expect(defaultStage({ active: true, run: {}, status: 'WAITING_FOR_EVIDENCE', available_stages: ['baseline', 'attack'] })).toBe('attack')
  })
})
