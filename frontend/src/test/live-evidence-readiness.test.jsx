import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import LiveEvidenceReadiness from '../components/intelligence/LiveEvidenceReadiness'

describe('live evidence prerequisite', () => {
  it('explains when the selected GCP run is not active', () => {
    render(<LiveEvidenceReadiness result={{ ready: false, reason: 'active_gcp_run_required' }} />)
    expect(screen.getByText('This is not the active GCP run.')).toBeInTheDocument()
  })

  it('shows correlation progress without claiming containment', () => {
    render(<LiveEvidenceReadiness result={{ ready: false, reason: 'activity_events_pending', matched_count: 1, expected_count: 3 }} />)
    expect(screen.getByText('1 of 3 controlled calls matched.')).toBeInTheDocument()
    expect(screen.getByText(/Live containment readiness is not established/)).toBeInTheDocument()
  })

  it('labels a successful result as a prerequisite only', () => {
    render(<LiveEvidenceReadiness result={{ ready: true, reason: 'live_detection_evidence_present' }} />)
    expect(screen.getByText(/does not authorize containment or verify security/)).toBeInTheDocument()
  })

  it('warns when the result is stale after an error', () => {
    render(<LiveEvidenceReadiness result={{ ready: true, reason: 'live_detection_evidence_present' }} error={new Error('offline')} stale />)
    expect(screen.getByRole('alert')).toHaveTextContent('Previous result is stale')
  })
})
