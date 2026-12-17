// Mirrors backend/app/services/workflow_models.py. The backend is authoritative for stage states and progress_pct;
// these labels only render what it reports.
export const WORKFLOW_STAGES = [
  ['VALIDATING_ENVIRONMENT', 'Validate environment'],
  ['WAITING_FOR_ACTIVATION_AUTHORIZATION', 'Activation authorization'],
  ['VALIDATING_ACTIVATION_AUTHORIZATION', 'Revalidate activation'],
  ['RESTORING_BASELINE', 'Restore baseline'],
  ['VERIFYING_BASELINE', 'Verify baseline'],
  ['ARCHIVING_PREVIOUS_RUN', 'Archive previous run'],
  ['ACTIVATING_SCENARIO', 'Activate scenario'],
  ['CAPTURING_ATTACK_STATE', 'Capture attack state'],
  ['WAITING_FOR_EVIDENCE', 'Wait for evidence'],
  ['DETECTING_THREATS', 'Detect threats'],
  ['ANALYZING_ATTACK_PATHS', 'Analyze attack paths'],
  ['SIMULATING_STRATEGIES', 'Simulate strategies'],
  ['SELECTING_STRATEGY', 'Select strategy'],
  ['VALIDATING_CONTAINMENT_AUTHORIZATION', 'Revalidate containment'],
  ['WAITING_FOR_CONTAINMENT_AUTHORIZATION', 'Containment authorization'],
  ['EXECUTING_CONTAINMENT', 'Execute containment'],
  ['VERIFYING_OUTCOME', 'Verify outcome'],
  ['GENERATING_REPORT', 'Generate report'],
  ['REPORT_READY', 'Report ready'],
]
export const STAGE_LABEL = Object.fromEntries(WORKFLOW_STAGES)
export const stageLabel = (s) => STAGE_LABEL[s] || String(s || '').replaceAll('_', ' ').toLowerCase()

export const TERMINAL = new Set(['COMPLETED', 'BLOCKED', 'FAILED', 'TIMED_OUT', 'INTERRUPTED', 'CANCELLED'])
export const isTerminal = (wf) => !!wf && TERMINAL.has(wf.status) && wf.stage === 'REPORT_READY'
export const isActive = (wf) => !!wf && !isTerminal(wf)
export const isWaiting = (wf) => !!wf && (wf.status === 'WAITING_FOR_AUTHORIZATION' || wf.status === 'WAITING_FOR_EVIDENCE')

export function workflowTone(wf) {
  if (!wf) return 'off'
  if (wf.status === 'WAITING_FOR_AUTHORIZATION') return 'warn'
  if (!TERMINAL.has(wf.status)) return 'accent'
  if (wf.status === 'COMPLETED') {
    return ['CONTAINED'].includes(wf.outcome) ? 'ok' : ['CONTAINED_WITH_DISRUPTION', 'VERIFICATION_UNKNOWN', 'NO_ELIGIBLE_STRATEGY'].includes(wf.outcome) ? 'warn' : 'bad'
  }
  return wf.status === 'CANCELLED' ? 'neutral' : 'bad'
}

// Outcome text never upgrades a failed/blocked/cancelled workflow because its report was generated.
export function outcomeLabel(wf) {
  if (!wf) return ''
  if (!TERMINAL.has(wf.status) || wf.stage !== 'REPORT_READY') return wf.status === 'WAITING_FOR_AUTHORIZATION' ? 'Waiting for authorization' : wf.status === 'WAITING_FOR_EVIDENCE' ? 'Waiting for evidence' : 'Running'
  return String(wf.outcome || wf.status).replaceAll('_', ' ').toLowerCase().replace(/^./, (c) => c.toUpperCase())
}

// Visible timeline steps: skipped optional authorization waits are hidden when skipped.
export function timelineSteps(wf) {
  const st = wf?.stage_states || {}
  return WORKFLOW_STAGES.filter(([id]) => !(id.startsWith('WAITING_FOR_') && id !== 'WAITING_FOR_EVIDENCE' && st[id]?.status === 'SKIPPED'))
    .map(([id, label]) => ({ id, label, status: st[id]?.status || 'PENDING', error: st[id]?.error || null, durationMs: st[id]?.duration_ms ?? null }))
}

export const LAB_HEALTH = {
  BASELINE_VERIFIED: ['ok', 'Baseline verified'],
  BASELINE_WITH_TEMPORARY_PROTECTION: ['ok', 'Baseline · temporary protection'],
  BASELINE_WITH_SESSION_PROTECTION: ['ok', 'Baseline · sessions contained'],
  SCENARIO_ACTIVE: ['accent', 'Scenario active'],
  MUTATION_IN_PROGRESS: ['warn', 'Change in progress'],
  RECOVERY_REQUIRED: ['bad', 'Recovery required'],
  BASELINE_UNVERIFIED: ['warn', 'Baseline unverified'],
  ENVIRONMENT_UNAVAILABLE: ['bad', 'Environment unavailable'],
}
