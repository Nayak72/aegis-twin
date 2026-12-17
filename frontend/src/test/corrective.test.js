import { describe, expect, it } from 'vitest'
import { canonicalPositions } from '../components/graph/graphLayout'
import { workspaceState } from '../components/scenarios/workspace'
import { remediationFeedback, resetFeedback, resolveRemediationStrategy, rollbackFeedback, runFeedback, verificationFeedback } from '../lib/outcomes'

const node = (id, type) => ({ data: { id, type, label: id } })

describe('strategy mismatch (test 8)', () => {
  const approval = { valid: true, strategy_id: 'A', action_id: 7 }
  it('shows the strategy selected in the simulator, not the approved one', () => {
    const r = resolveRemediationStrategy({ selectedStrategyId: 'B', recommendedId: 'A', approval })
    expect(r).toEqual({ strategyId: 'B', mismatch: true, approvalApplies: false })
  })
  it('an approval applies only to its own strategy', () => {
    expect(resolveRemediationStrategy({ selectedStrategyId: 'A', approval }).approvalApplies).toBe(true)
    expect(resolveRemediationStrategy({ selectedStrategyId: null, recommendedId: 'A', approval: { ...approval, valid: false } }).approvalApplies).toBe(false)
  })
})

describe('canonical comparison layout (test 9)', () => {
  it('places shared nodes identically regardless of which snapshot they came from', () => {
    const before = { nodes: [node('u', 'SERVICE_ACCOUNT'), node('s', 'IMPERSONATION_SESSION'), node('b', 'GCS_BUCKET')] }
    const afterA = { nodes: [node('u', 'SERVICE_ACCOUNT'), node('b', 'GCS_BUCKET')] }
    const afterB = { nodes: [node('u', 'SERVICE_ACCOUNT'), node('s', 'IMPERSONATION_SESSION'), node('b', 'GCS_BUCKET')] }
    const all = canonicalPositions([before, afterA, afterB])
    expect(canonicalPositions([before, afterB, afterA])).toEqual(all) // order-independent
    for (const id of ['u', 's', 'b']) expect(all[id]).toBeDefined()
    // switching strategy (A -> B) does not move the before graph's nodes: one map for the whole simulation
    expect(all.u).toEqual(canonicalPositions([before, afterA, afterB]).u)
  })
})

describe('operation feedback (test 13)', () => {
  it('never reports failure, partial, dry-run or unknown as success', () => {
    expect(remediationFeedback({ status: 'FAILED' }).kind).toBe('error')
    expect(remediationFeedback({ status: 'PARTIAL' }).kind).toBe('warn')
    expect(remediationFeedback({ status: 'DRY_RUN' }).kind).toBe('info')
    expect(remediationFeedback({ status: 'UNKNOWN' }).kind).toBe('warn')
    expect(runFeedback({ status: 'SETUP_FAILED', run_id: 'x' }).kind).toBe('error')
    expect(runFeedback({ status: 'DRY_RUN' }).kind).toBe('info')
    expect(rollbackFeedback({ status: 'PARTIAL' }).kind).toBe('warn')
    expect(resetFeedback({ status: 'INCOMPLETE' }).kind).toBe('warn')
    expect(resetFeedback({ status: 'RESTORED_UNVERIFIED' }).kind).toBe('warn')
    expect(resetFeedback({ status: 'WEIRD' }).kind).toBe('warn')
    expect(runFeedback({ run_id: 'r', run: { status: 'SOMETHING_NEW' } }).kind).toBe('warn')
    expect(remediationFeedback({ status: 'SOMETHING_NEW' }).kind).toBe('warn')
    expect(remediationFeedback({}).kind).toBe('warn')
  })
  it('reports security and availability separately', () => {
    const f = verificationFeedback({ security_status: 'PASS', availability_status: 'FAIL' })
    expect(f.kind).toBe('warn')
    expect(f.message).toMatch(/outage/)
    expect(verificationFeedback({ security_status: 'PASS', availability_status: 'PASS' }).kind).toBe('success')
  })
})

describe('workspace states', () => {
  it('distinguishes loading, never executed, active, historical, failed and unavailable', () => {
    expect(workspaceState({ workspaceLoading: true })).toBe('loading')
    expect(workspaceState({ workspaceError: new Error('x') })).toBe('unavailable')
    expect(workspaceState({ workspace: { never_executed: true } })).toBe('never_executed')
    expect(workspaceState({ workspace: { active: true, status: 'SIMULATED' } })).toBe('active')
    expect(workspaceState({ workspace: { active: false, status: 'RESET' } })).toBe('historical')
    expect(workspaceState({ workspace: { active: true, status: 'FAILED' } })).toBe('failed')
  })
})
