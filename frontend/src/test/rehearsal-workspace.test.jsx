import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import RehearsalWorkspace from '../pages/RehearsalWorkspace'

vi.mock('../context/AppContext', () => ({ useApp: () => ({
  viewedWorkflow: { workflow_id: 'wf-1', rehearsal_id: 'rh-1', status: 'COMPLETED' },
  selectedRehearsalStrategyId: null, setSelectedRehearsalStrategyId: vi.fn(),
}) }))
vi.mock('../hooks/usePolling', () => ({ useApi: () => ({ data: {
  rehearsal_id: 'rh-1', baseline: { graph: { nodes: [], edges: [] } }, configured: { graph: { nodes: [], edges: [] } },
  resulting_graph: { nodes: [], edges: [] },
  detection: { classification: 'Simulated finding', severity: 'High', rules: ['R01'], timeline: [], mitre: [] },
  analysis: { paths: [], reachable_critical: [], unknown_critical: [] },
  simulation: { recommendation: { explanation: 'Model recommendation' }, strategies: [{ strategy_id: 's1', title: 'Model strategy', predicted_graph: { nodes: [], edges: [] }, risk_reduction: 1, disruption: 0 }] },
  containment: { strategy_id: 's1', status: 'SIMULATED', changes: [] },
  verification: { security_status: 'UNKNOWN', services: [], authorization_uncertainty: ['SCP visibility unavailable'] },
} }) }))
vi.mock('../components/graph/CloudGraph', () => ({ default: ({ label }) => <div>{label}</div> }))
vi.mock('../components/graph/GraphInspector', () => ({ default: () => <div>Inspector</div> }))
vi.mock('../components/graph/GraphComparison', () => ({ default: () => <div>Model graph comparison</div> }))

describe('rehearsal workspace pages', () => {
  it.each([['cloud', 'Cloud Twin'], ['intelligence', 'Threat Intelligence'], ['analysis', 'Attack Analysis'],
    ['simulation', 'Containment Simulator'], ['remediation', 'Remediation']])('shows %s under the same simulated run', (section, title) => {
    render(<RehearsalWorkspace section={section} />)
    expect(screen.getByRole('heading', { name: title })).toBeInTheDocument()
    expect(screen.getByText(/AWS rehearsal — simulated/)).toBeInTheDocument()
    expect(screen.getByText(/No AWS scenario activity/)).toBeInTheDocument()
    expect(screen.getByText('rh-1')).toBeInTheDocument()
  })
})
