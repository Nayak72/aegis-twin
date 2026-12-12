import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import Header from '../components/layout/Header'

vi.mock('../components/scenarios/ScenarioSelector', () => ({ default: () => <div>Scenario selector</div>, RunScenarioButton: () => null }))
vi.mock('../context/AppContext', async () => {
  const React = await import('react')
  return { useApp: () => {
    const [workspaceView, setWorkspaceView] = React.useState('rehearsal')
    return { status: { mode: 'aws', dry_run: true }, scenarios: [], scenarioId: 's1', workflowMode: 'aws_rehearsal',
      viewedWorkflow: { scenario_id: 's1' }, workspaceView, setWorkspaceView }
  } }
})

describe('rehearsal workspace switch', () => {
  it('allows returning to the live or historical view without starting an execution', () => {
    render(<MemoryRouter><Header /></MemoryRouter>)
    fireEvent.click(screen.getByRole('button', { name: 'View live / historical workspace' }))
    expect(screen.getByText(/Viewing live \/ historical workspace/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'View rehearsal' }))
    expect(screen.getByText(/Viewing simulated rehearsal/)).toBeInTheDocument()
  })
})
