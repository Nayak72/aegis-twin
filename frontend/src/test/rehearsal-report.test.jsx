import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import Reports from '../pages/Reports'

vi.mock('../context/AppContext', async () => {
  const React = await import('react')
  return { useApp: () => {
    const [selectedRehearsalStrategyId, setSelectedRehearsalStrategyId] = React.useState(null)
    return { scenarios: [], workflowMode: 'aws_rehearsal',
      workflow: { scenario_id: 'excessive_s3_access', status: 'COMPLETED', rehearsal_id: 'rh-1' },
      viewedWorkflow: { scenario_id: 'excessive_s3_access', status: 'COMPLETED', rehearsal_id: 'rh-1' },
      selectedRehearsalStrategyId, setSelectedRehearsalStrategyId }
  } }
})
vi.mock('../hooks/usePolling', () => ({ useApi: () => ({ data: {
  scenario_id: 'excessive_s3_access', rehearsal_id: 'rh-1', warning: 'Simulated; no AWS verification.',
  detection: { classification: 'Synthetic event', severity: 'High', rules: ['R01'], timeline: [] },
  configured: { graph: { id: 'before' } }, resulting_graph: { id: 'executed' },
  verification: { security_status: 'UNKNOWN', services: [], authorization_uncertainty: ['SCP visibility unavailable'] },
  containment: { strategy_id: 'first' }, simulation: { recommendation: { explanation: 'Model recommendation' }, strategies: [
    { strategy_id: 'first', title: 'First strategy', risk_reduction: 1, disruption: 0, predicted_graph: { id: 'first-graph' } },
    { strategy_id: 'second', title: 'Second strategy', risk_reduction: 1, disruption: 0.8, predicted_graph: { id: 'second-graph' } },
  ] },
} }) }))
vi.mock('../components/graph/GraphComparison', () => ({ default: ({ panels }) => <div>{panels.map((p) => p.graph?.id).join(' / ')}</div> }))

describe('rehearsal report', () => {
  it('labels results as simulated and changes only the inspected prediction', () => {
    render(<MemoryRouter><Reports /></MemoryRouter>)
    fireEvent.click(screen.getByRole('button', { name: 'Open latest simulated rehearsal' }))
    expect(screen.getByText(/AWS verification: not performed/)).toBeInTheDocument()
    expect(screen.getByText(/SCP visibility unavailable/)).toBeInTheDocument()
    expect(screen.getByText('before / first-graph / executed')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Second strategy' }))
    expect(screen.getByText('before / second-graph / executed')).toBeInTheDocument()
  })
})
