import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import Overview from '../pages/Overview'

const state = vi.hoisted(() => ({ preview: vi.fn() }))
vi.mock('../api/client', () => ({ api: { previewLiveScope: state.preview, monitoringHealth: vi.fn() } }))
vi.mock('../hooks/usePolling', () => ({ useApi: () => ({ data: { checks: [] } }) }))
vi.mock('../components/scenarios/ScenarioSelector', () => ({ RunScenarioButton: () => null }))
vi.mock('../context/AppContext', () => ({ useApp: () => ({
  scenarios: [{ id: 'excessive_storage_access', number: 1, title: 'Example', affected_identity: 'reports', critical_targets: [] }],
  scenarioId: 'excessive_storage_access', selectScenario: vi.fn(), status: { mode: 'gcp', dry_run: false }, mode: 'gcp', fixture: false,
}) }))

const review = {
  project_id: 'aegistwin-gcp-lab', region: 'us-central1', operator_principal: 'sa:controller', affected_identity: 'reports', critical_targets: ['sensitive-bucket'],
  expires_at: '2026-12-09T00:00:00Z', activation_digest: '123abc', discovery: { guardrail_visibility: 'unavailable', authorization_uncertainty: ['Deny policy unreadable'] },
  baseline_restoration: [], scenario_setup: [{ op: 'add_iam_binding_member', target: 'sensitive-bucket', resource_name: '//storage.googleapis.com/projects/_/buckets/sensitive', role: 'roles/storage.objectViewer', before: null, after: { members: [] } }],
  activity: [], known_sessions: [], notes: [], preconditions: [], safety_checks: [],
}

describe('live activation review', () => {
  it('loads the selected scenario as review only, with exact operation details and uncertainty', async () => {
    state.preview.mockResolvedValueOnce(review)
    render(<MemoryRouter><Overview /></MemoryRouter>)
    fireEvent.click(screen.getByRole('button', { name: 'Review activation scope' }))
    expect(await screen.findByText('aegistwin-gcp-lab · us-central1')).toBeInTheDocument()
    expect(state.preview).toHaveBeenCalledWith('excessive_storage_access')
    expect(screen.getByText(/does not authorize a run/)).toBeInTheDocument()
    expect(screen.getByText(/Deny policy unreadable/)).toBeInTheDocument()
    expect(screen.getByText(/Automatic containment guardrails are not established/)).toBeInTheDocument()
    expect(screen.getByText(/add_iam_binding_member · sensitive-bucket/)).toBeInTheDocument()
    expect(screen.getByText(/"members"/)).toBeInTheDocument()
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('shows a failed scope review without displaying a previous plan', async () => {
    state.preview.mockRejectedValueOnce(new Error('operator validation failed'))
    render(<MemoryRouter><Overview /></MemoryRouter>)
    fireEvent.click(screen.getByRole('button', { name: 'Review activation scope' }))
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('operator validation failed'))
    expect(screen.queryByText('aegistwin-gcp-lab · us-central1')).not.toBeInTheDocument()
  })
})
