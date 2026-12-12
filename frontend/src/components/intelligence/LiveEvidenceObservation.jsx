import { useRef, useState } from 'react'
import { api } from '../../api/client'
import { useApi } from '../../hooks/usePolling'

const LABELS = {
  RUNNING: 'Observing live evidence', READY: 'Evidence prerequisite was met', BLOCKED: 'Observation stopped: prerequisite blocked',
  TIMED_OUT: 'Observation timed out', CANCELLED: 'Observation cancelled', FAILED: 'Observation failed',
  INTERRUPTED: 'Observation interrupted by backend restart',
}

export default function LiveEvidenceObservation({ scenarioId, runId }) {
  const latest = useApi((signal) => api.latestEvidenceObservation(scenarioId, runId, signal), [scenarioId, runId], 6000)
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState(null)
  const retryKey = useRef(null)
  const observation = latest.data?.observation
  const start = async () => {
    setStarting(true)
    setError(null)
    retryKey.current ||= crypto.randomUUID()
    try {
      const result = await api.startEvidenceObservation(scenarioId, runId, retryKey.current)
      latest.setData({ observation: result })
      retryKey.current = null
    } catch (err) {
      setError(err)
      // Keep the same key when the response may have been lost; retry cannot start a duplicate.
      if (err.status && err.status !== 0 && err.status !== 503) retryKey.current = null
      if (err.code === 'observation_in_progress') latest.reload()
    } finally {
      setStarting(false)
    }
  }
  return <section aria-label="Evidence observation" className="border border-line rounded-lg p-3 mb-5 text-xs">
    <h2 className="font-semibold text-fg">Evidence observation</h2>
    <p className="text-muted mt-1">Read-only tracking for this run. It does not start activity or authorize containment.</p>
    {latest.error && <p role="alert" className="text-bad mt-1">Could not load observation: {latest.error.message}{latest.stale ? ' · Previous status is stale.' : ''}</p>}
    {error && <p role="alert" className="text-bad mt-1">Could not start observation: {error.message}</p>}
    {observation && <p className="mt-1">{LABELS[observation.status] || `Observation status: ${observation.status}`}
      {observation.status === 'RUNNING' && observation.readiness?.reason === 'activity_events_pending' &&
        ` · ${observation.readiness.matched_count} of ${observation.readiness.expected_count} controlled calls matched`}</p>}
    {observation?.result?.reason && <p className="text-muted mt-1">Reason: {observation.result.reason.replaceAll('_', ' ')}</p>}
    {observation?.status === 'READY' && <p className="text-muted mt-1">This recorded observation does not verify current security; see the current prerequisite above.</p>}
    <button type="button" className="mt-2 text-accent hover:underline disabled:opacity-50" onClick={start}
      disabled={starting || latest.loading || observation?.status === 'RUNNING'}>
      {starting ? 'Starting observation…' : observation ? 'Start another observation' : 'Observe evidence delivery'}
    </button>
  </section>
}
