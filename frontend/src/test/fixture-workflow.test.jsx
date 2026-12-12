import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import Overview from '../pages/Overview'
import { isAutomatedWorkspace } from '../components/scenarios/workspace'

const state = vi.hoisted(() => ({ start: vi.fn(), rehearsal: vi.fn(), busy: false, mode: 'fixture' }))
vi.mock('../hooks/usePolling', () => ({ useApi: () => ({ data: { checks: [] } }) }))
vi.mock('../context/AppContext', () => ({
  useApp: () => ({
    scenarios: [{ id: 'excessive_s3_access', number: 1, title: 'Example', affected_identity: 'reports', critical_targets: [] }],
    scenarioId: 'excessive_s3_access', selectScenario: vi.fn(), status: state.mode === 'fixture' ? { mode: 'fixture' } : { mode: 'aws', dry_run: true },
    startFixtureWorkflow: state.start, startRehearsal: state.rehearsal, workflowMode: state.mode, workflowReady: true, startingWorkflow: state.busy,
  }),
}))

describe('fixture execution on Overview', () => {
  it('starts the selected full workflow directly and explains the fixture scope', () => {
    render(<MemoryRouter><Overview /></MemoryRouter>)
    expect(screen.getByText(/No AWS resources are changed/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Run full fixture scenario' }))
    expect(state.start).toHaveBeenCalledWith('excessive_s3_access')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })
  it('uses automatic controls only for the matching active fixture workflow', () => {
    const workflow = { scenario_id: 's1', run_id: 'r1', status: 'RUNNING' }
    expect(isAutomatedWorkspace({ mode: 'fixture' }, workflow, 's1', 'r1')).toBe(true)
    expect(isAutomatedWorkspace({ mode: 'fixture' }, workflow, 's1', 'r2')).toBe(false)
    expect(isAutomatedWorkspace({ mode: 'aws' }, workflow, 's1', 'r1')).toBe(false)
    expect(isAutomatedWorkspace({ mode: 'fixture' }, { ...workflow, status: 'FAILED' }, 's1', 'r1')).toBe(false)
  })
  it('launches the labelled AWS rehearsal without opening a live approval dialog', () => {
    state.mode = 'aws_rehearsal'
    try {
      render(<MemoryRouter><Overview /></MemoryRouter>)
      expect(screen.getByText(/uses synthetic evidence/)).toBeInTheDocument()
      fireEvent.click(screen.getByRole('button', { name: 'Run AWS rehearsal' }))
      expect(state.rehearsal).toHaveBeenCalledWith('excessive_s3_access')
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    } finally {
      state.mode = 'fixture'
    }
  })
})
