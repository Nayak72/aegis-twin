import { act, fireEvent, render, renderHook, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import Overview from '../pages/Overview'
import { isAutomatedWorkspace } from '../components/scenarios/workspace'
import { acceptContext, clearIntent, intentKey } from '../context/AppContext'
import { useApi } from '../hooks/usePolling'
import { isTerminal, outcomeLabel, timelineSteps, workflowTone } from '../lib/workflow'

const state = vi.hoisted(() => ({ start: vi.fn(), fixture: true, eligibility: { can_start_workflow: true, blockers: {} } }))
vi.mock('../context/AppContext', async (importOriginal) => {
  const actual = await importOriginal()
  return {
    ...actual,
    useApp: () => ({
      scenarios: [{ id: 'excessive_storage_access', number: 1, title: 'Example', affected_identity: 'reports', critical_targets: [] }],
      scenarioId: 'excessive_storage_access', selectScenario: vi.fn(), status: { mode: state.fixture ? 'fixture' : 'gcp', dry_run: false },
      mode: state.fixture ? 'fixture' : 'gcp', fixture: state.fixture, lab: { context_revision: 1 }, workflow: null,
      startScenario: state.start, busyAction: null, eligibility: state.eligibility, setSignInOpen: vi.fn(),
    }),
  }
})

describe('universal workflow on Overview', () => {
  afterEach(() => { state.start.mockClear(); state.eligibility = { can_start_workflow: true, blockers: {} } })

  it('one action starts the whole workflow and explains the fixture scope', () => {
    render(<MemoryRouter><Overview /></MemoryRouter>)
    expect(screen.getByText(/No GCP resources are changed/)).toBeInTheDocument()
    fireEvent.click(screen.getByTestId('run-excessive_storage_access'))
    expect(state.start).toHaveBeenCalledWith('excessive_storage_access')
    expect(screen.queryByRole('button', { name: /rehearsal/i })).toBeNull()
  })

  it('is disabled when the server-side eligibility matrix refuses a start', () => {
    state.eligibility = { can_start_workflow: false, blockers: { workflow_start: 'recovery_required' } }
    render(<MemoryRouter><Overview /></MemoryRouter>)
    expect(screen.getByTestId('run-excessive_storage_access')).toBeDisabled()
  })

  it('associates a run with its workflow by scenario and run id', () => {
    const workflow = { scenario_id: 's1', run_id: 'r1', status: 'RUNNING' }
    expect(isAutomatedWorkspace({ mode: 'fixture' }, workflow, 's1', 'r1')).toBe(true)
    expect(isAutomatedWorkspace({ mode: 'gcp' }, workflow, 's1', 'r1')).toBe(true)
    expect(isAutomatedWorkspace({ mode: 'fixture' }, workflow, 's1', 'r2')).toBe(false)
    expect(isAutomatedWorkspace({ mode: 'fixture' }, { ...workflow, run_id: null }, 's1', 'r2')).toBe(true) // pending run
  })
})

describe('workflow state helpers', () => {
  it('never reports a failed/blocked/cancelled workflow as successful after its report is generated', () => {
    for (const status of ['FAILED', 'BLOCKED', 'CANCELLED', 'TIMED_OUT', 'INTERRUPTED']) {
      const wf = { status, outcome: status, stage: 'REPORT_READY' }
      expect(isTerminal(wf)).toBe(true)
      expect(outcomeLabel(wf).toLowerCase()).not.toMatch(/contained|success/)
      expect(workflowTone(wf)).not.toBe('ok')
    }
    expect(workflowTone({ status: 'COMPLETED', outcome: 'CONTAINMENT_FAILED', stage: 'REPORT_READY' })).toBe('bad')
    expect(workflowTone({ status: 'COMPLETED', outcome: 'CONTAINED_WITH_DISRUPTION', stage: 'REPORT_READY' })).toBe('warn')
    expect(isTerminal({ status: 'RUNNING', stage: 'GENERATING_REPORT' })).toBe(false)
  })

  it('hides skipped authorization waits but keeps every real stage', () => {
    const steps = timelineSteps({ stage_states: { WAITING_FOR_ACTIVATION_AUTHORIZATION: { status: 'SKIPPED' }, VALIDATING_ACTIVATION_AUTHORIZATION: { status: 'COMPLETED' } } })
    expect(steps.find((s) => s.id === 'WAITING_FOR_ACTIVATION_AUTHORIZATION')).toBeUndefined()
    expect(steps.find((s) => s.id === 'VALIDATING_ACTIVATION_AUTHORIZATION').status).toBe('COMPLETED')
    expect(steps.find((s) => s.id === 'WAITING_FOR_EVIDENCE')).toBeDefined()
  })
})

describe('authoritative lab context', () => {
  it('ignores a late response with an older context revision', () => {
    const a = { environment_id: 'fixture:local', context_revision: 10, active_workflow_id: 'wf-new' }
    const old = { environment_id: 'fixture:local', context_revision: 7, active_workflow_id: null }
    expect(acceptContext(a, old)).toBe(a)
    expect(acceptContext(a, { ...a, context_revision: 11 }).context_revision).toBe(11)
    // a different environment (mode switch) always replaces the snapshot
    expect(acceptContext(a, { environment_id: 'gcp:p:1:us-central1', context_revision: 1 }).environment_id).toBe('gcp:p:1:us-central1')
  })

  it('reuses the idempotency key for a retry of the same intent only', () => {
    clearIntent()
    const k1 = intentKey('start', 'excessive_storage_access')
    expect(intentKey('start', 'excessive_storage_access')).toBe(k1)
    expect(intentKey('start', 'risky_service_account_impersonation')).not.toBe(k1)
    clearIntent()
    expect(intentKey('start', 'excessive_storage_access')).not.toBe(k1)
    expect(sessionStorage.getItem('aegis.pendingIntent')).not.toMatch(/secret|token/i)
  })
})

describe('single-flight polling', () => {
  it('never aborts an in-flight request on an interval tick', async () => {
    vi.useFakeTimers()
    try {
      const signals = []
      let resolve
      const { unmount } = renderHook(() => useApi((signal) => { signals.push(signal); return new Promise((r) => { resolve = r }) }, ['k'], 100))
      await act(async () => { vi.advanceTimersByTime(450) })
      expect(signals).toHaveLength(1) // ticks were skipped while the first request was still pending
      expect(signals[0].aborted).toBe(false)
      await act(async () => { resolve('ok') })
      await act(async () => { vi.advanceTimersByTime(150) })
      expect(signals.length).toBeGreaterThanOrEqual(2)
      unmount()
      expect(signals.at(-1).aborted).toBe(true) // unmount aborts
    } finally { vi.useRealTimers() }
  })
})
