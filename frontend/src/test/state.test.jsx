import { act, render, renderHook, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { useApi } from '../hooks/usePolling'

const SCENARIOS = [1, 2, 3, 4].map((i) => ({ id: ['excessive_storage_access', 'risky_service_account_impersonation', 'unauthorized_cloud_run_invocation', 'abnormal_data_collection'][i - 1],
  number: i, title: `Scenario ${i}`, status: 'READY', active: false, description: '', affected_identity: 'u', critical_targets: [], setup_operation_count: 0, expected_result: '' }))

vi.mock('../api/client', () => {
  const api = {
    status: vi.fn(async () => ({ mode: 'fixture', execution: 'simulated' })),
    scenarios: vi.fn(async () => SCENARIOS),
    activeScenario: vi.fn(async () => ({ active: null })),
    environment: vi.fn(async () => ({ summary: { identities: 5, critical_assets: [] }, environment: { resources: [] } })),
    workspace: vi.fn(async (id) => ({ scenario: { id }, status: 'READY', run: null, simulation: null, available_stages: ['baseline', 'attack'] })),
    labContext: vi.fn(async () => ({ context_revision: 3, environment_id: 'fixture:local', mode: 'fixture', lab_health: 'BASELINE_VERIFIED',
      active_workflow: null, latest_workflow: null, mutation_eligibility: { can_start_workflow: true, can_reset: true, blockers: {} }, operator_session: { authenticated: false } })),
    workflowStart: vi.fn(), workflowPreview: vi.fn(),
  }
  return { api, ApiError: class extends Error {}, setCsrfToken: vi.fn() }
})

describe('useApi scoping', () => {
  it('clears data immediately and ignores responses of an old scope', async () => {
    const resolvers = {}
    const fn = (scope) => () => new Promise((res) => { resolvers[scope] = res })
    const { result, rerender } = renderHook(({ scope }) => useApi(fn(scope), [scope]), { initialProps: { scope: 'S1' } })
    await act(async () => resolvers.S1('one'))
    expect(result.current.data).toBe('one')
    rerender({ scope: 'S2' })
    expect(result.current.data).toBeNull()
    await act(async () => resolvers.S1('late-from-S1'))
    expect(result.current.data).toBeNull()
    await act(async () => resolvers.S2('two'))
    expect(result.current.data).toBe('two')
  })
  it('aborts the in-flight request on scope change', async () => {
    const signals = []
    const { rerender } = renderHook(({ s }) => useApi((signal) => { signals.push(signal); return new Promise(() => {}) }, [s]), { initialProps: { s: 1 } })
    rerender({ s: 2 })
    expect(signals[0].aborted).toBe(true)
    expect(signals[1].aborted).toBe(false)
  })
})

describe('AppContext + ScenarioSelector', () => {
  beforeEach(() => { localStorage.setItem('aegis.incident', '7'); localStorage.setItem('aegis.strategy', 'X') })

  it('purges legacy incident keys and offers exactly the 4 scenarios; selecting does not run', async () => {
    const { AppProvider } = await import('../context/AppContext')
    const { default: ScenarioSelector } = await import('../components/scenarios/ScenarioSelector')
    const { api } = await import('../api/client')
    render(<MemoryRouter><AppProvider><ScenarioSelector /></AppProvider></MemoryRouter>)
    expect(localStorage.getItem('aegis.incident')).toBeNull()
    expect(localStorage.getItem('aegis.strategy')).toBeNull()
    const trigger = await screen.findByRole('button', { name: /^Scenario:/ })
    await waitFor(() => expect(trigger).toHaveAccessibleName(/Excessive Cloud Storage access/))
    await act(async () => { trigger.click() })
    const options = await screen.findAllByRole('option')
    expect(options).toHaveLength(4)
    await act(async () => { options[3].click() })
    expect(localStorage.getItem('aegis.scenario')).toBe('abnormal_data_collection')
    expect(api.workflowStart).not.toHaveBeenCalled()
    expect(api.workflowPreview).not.toHaveBeenCalled()
  })

  it('scopes strategy selection to (scenario, run, simulation)', async () => {
    const { strategyScope } = await import('../context/AppContext')
    expect(strategyScope('s', 'r', 'sim-1')).toBe('s|r|sim-1')
    expect(strategyScope('s', 'r', null)).toBeNull()
  })
})
