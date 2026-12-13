import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import Overview from '../pages/Overview'

const state = vi.hoisted(() => ({ preview: vi.fn() }))
vi.mock('../api/client', () => ({ api: { previewLiveScope: state.preview, monitoringHealth: vi.fn() } }))
vi.mock('../hooks/usePolling', () => ({ useApi: () => ({ data: { checks: [] } }) }))
vi.mock('../components/scenarios/ScenarioSelector', () => ({ RunScenarioButton: () => null }))
vi.mock('../context/AppContext', () => ({ useApp: () => ({
  scenarios: [{ id: 'excessive_s3_access', number: 1, title: 'Example', affected_identity: 'reports', critical_targets: [] }],
  scenarioId: 'excessive_s3_access', selectScenario: vi.fn(), status: { mode: 'aws', dry_run: false }, mode: 'aws', fixture: false,
}) }))

const review = {
  account: '111122223333', region: 'us-east-1', operator_arn: 'arn:operator', affected_identity: 'reports', critical_targets: ['bucket'],
  expires_at: '2026-12-09T00:00:00Z', activation_digest: '123abc', discovery: { guardrail_visibility: 'unavailable', authorization_uncertainty: ['SCP unavailable'] },
  baseline_restoration: [], scenario_setup: [{ op: 'put_inline_policy', target: 'reports', target_arn: 'arn:reports', policy_name: 'scenario', before: null, after: { Statement: [] } }],
  activity: [], known_sessions: [], notes: [], preconditions: [], safety_checks: [],
}

describe('live activation review', () => {
  it('loads the selected scenario as review only, with exact operation details and uncertainty', async () => {
    state.preview.mockResolvedValueOnce(review)
    render(<MemoryRouter><Overview /></MemoryRouter>)
    fireEvent.click(screen.getByRole('button', { name: 'Review activation scope' }))
    expect(await screen.findByText('111122223333 · us-east-1')).toBeInTheDocument()
    expect(state.preview).toHaveBeenCalledWith('excessive_s3_access')
    expect(screen.getByText(/does not authorize a run/)).toBeInTheDocument()
    expect(screen.getByText(/SCP unavailable/)).toBeInTheDocument()
    expect(screen.getByText(/Automatic containment guardrails are not established/)).toBeInTheDocument()
    expect(screen.getByText(/put_inline_policy · reports/)).toBeInTheDocument()
    expect(screen.getByText(/"Statement"/)).toBeInTheDocument()
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('shows a failed scope review without displaying a previous plan', async () => {
    state.preview.mockRejectedValueOnce(new Error('operator validation failed'))
    render(<MemoryRouter><Overview /></MemoryRouter>)
    fireEvent.click(screen.getByRole('button', { name: 'Review activation scope' }))
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('operator validation failed'))
    expect(screen.queryByText('111122223333 · us-east-1')).not.toBeInTheDocument()
  })
})
