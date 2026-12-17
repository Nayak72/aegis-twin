const REASONS = {
  active_firebase_run_required: 'This is not the active Live Firebase run.',
  active_gcp_run_required: 'This is not the active live run.',
  complete_activity_required: 'Controlled activity is incomplete or its outcome was not recorded.',
  activity_request_ids_required: 'Controlled activity request IDs are missing or invalid.',
  detection_pending: 'Waiting for a detection to be attributed to this run.',
  matching_detection_required: 'A matching live detection is not available yet or its scope differs.',
  detection_classification_mismatch: 'The detection was not classified as the selected scenario.',
  supporting_event_ids_required: 'Detection evidence has missing or malformed supporting event IDs.',
  live_attributed_support_required: 'Some detection evidence is missing, non-live or attributed to another run.',
  activity_events_pending: 'Waiting for live events matching the controlled activity.',
  live_detection_evidence_present: 'Controlled activity and supporting detection evidence have live event matches.',
}

export default function LiveEvidenceReadiness({ result, error, stale }) {
  if (!result && !error) return null
  return <section aria-label="Live evidence prerequisite" className="border border-line rounded-lg p-3 mb-5 text-xs">
    <h2 className="font-semibold text-fg">Live evidence prerequisite</h2>
    {error && <p role="alert" className="text-bad mt-1">Could not check live evidence: {error.message}{stale ? ' · Previous result is stale.' : ''}</p>}
    {result && <>
      <p className="mt-1">{REASONS[result.reason] || 'Evidence status is unavailable.'}</p>
      {result.reason === 'activity_events_pending' && <p className="mt-1">{result.matched_count} of {result.expected_count} controlled calls matched.</p>}
      <p className="text-muted mt-1">{result.ready ? 'This is one prerequisite only; it does not authorize containment or verify security.' : 'Live containment readiness is not established.'}</p>
    </>}
  </section>
}
