import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import LiveEvidenceObservation from '../components/intelligence/LiveEvidenceObservation'

const mocks = vi.hoisted(() => ({ start: vi.fn(), setData: vi.fn(), reload: vi.fn(), data: null, error: null }))
vi.mock('../api/client', () => ({ api: { startEvidenceObservation: mocks.start, latestEvidenceObservation: vi.fn() } }))
vi.mock('../hooks/usePolling', () => ({ useApi: () => ({ data: mocks.data, error: mocks.error, loading: false, setData: mocks.setData, reload: mocks.reload }) }))

beforeEach(() => { mocks.start.mockReset(); mocks.setData.mockReset(); mocks.reload.mockReset(); mocks.data = null; mocks.error = null })

describe('persistent evidence observation', () => {
  it('starts read-only observation for the active run', async () => {
    mocks.start.mockResolvedValue({ observation_id: 'obs-1', status: 'RUNNING' })
    render(<LiveEvidenceObservation scenarioId="scenario" runId="run" />)
    expect(screen.getByText(/does not start activity or authorize containment/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Observe evidence delivery' }))
    await waitFor(() => expect(mocks.setData).toHaveBeenCalledWith({ observation: { observation_id: 'obs-1', status: 'RUNNING' } }))
    expect(mocks.start).toHaveBeenCalledWith('scenario', 'run', expect.any(String))
  })

  it('recovers the stored observation after a new mount and prevents a duplicate', () => {
    mocks.data = { observation: { status: 'RUNNING', readiness: { reason: 'activity_events_pending', matched_count: 1, expected_count: 2 } } }
    render(<LiveEvidenceObservation scenarioId="scenario" runId="run" />)
    expect(screen.getByText(/1 of 2 controlled calls matched/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Start another observation' })).toBeDisabled()
  })

  it('reports restart interruption without claiming security verification', () => {
    mocks.data = { observation: { status: 'INTERRUPTED' } }
    render(<LiveEvidenceObservation scenarioId="scenario" runId="run" />)
    expect(screen.getByText(/interrupted by backend restart/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Start another observation' })).toBeEnabled()
  })

  it('reuses the idempotency key after a lost response', async () => {
    mocks.start.mockRejectedValueOnce(Object.assign(new Error('network lost'), { status: 0 })).mockResolvedValueOnce({ status: 'RUNNING' })
    render(<LiveEvidenceObservation scenarioId="scenario" runId="run" />)
    fireEvent.click(screen.getByRole('button', { name: 'Observe evidence delivery' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('network lost')
    fireEvent.click(screen.getByRole('button', { name: 'Observe evidence delivery' }))
    await waitFor(() => expect(mocks.start).toHaveBeenCalledTimes(2))
    expect(mocks.start.mock.calls[0][2]).toBe(mocks.start.mock.calls[1][2])
  })
})
