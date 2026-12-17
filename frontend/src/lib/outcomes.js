// Domain-status interpretation for operation feedback. HTTP 200 is never treated as proof of success.
const TONE = {
  SUCCEEDED: 'success', EXECUTED: 'success', VERIFIED: 'success',
  DRY_RUN: 'info',
  PARTIAL: 'warn', INCOMPLETE: 'warn', UNKNOWN: 'warn', PARTIALLY_CONTAINED: 'warn',
  FAILED: 'error', SETUP_FAILED: 'error', ABORTED: 'error', ACTIVITY_FAILED: 'error', ACTIVITY_PARTIAL: 'warn',
}

export function outcomeTone(status) {
  return TONE[status] || 'warn'
}

// Monitoring / identity check tone. The backend's status field is authoritative: PASS ok, FAIL bad, UNKNOWN (uncertain or
// unavailable) warn - never rendered as a pass. The boolean is only a fallback for responses without a status.
export function healthTone(c) {
  const st = c?.status
  if (st === 'PASS') return 'ok'
  if (st === 'FAIL') return 'bad'
  if (st) return 'warn'
  if (c?.ok === true) return 'ok'
  if (c?.ok === false) return 'bad'
  return 'warn'
}

export function healthLabel(c) {
  return c?.status || (c?.ok === true ? 'PASS' : c?.ok === false ? 'FAIL' : 'UNKNOWN')
}

// The one execution-mode value the UI shows: fixture | gcp_dry_run | gcp_live | gcp_disconnected.
export function executionMode(status) {
  if (!status) return { id: 'unknown', label: '—', short: '—', tone: 'neutral', changesGcp: false, changesAws: false, detail: '' }
  const m = status.execution_mode
  const conn = status.cloud_connection
  const id = m?.id || (status.mode === 'fixture' ? 'fixture' : conn === 'disconnected' ? 'gcp_disconnected'
    : status.dry_run ? 'gcp_dry_run' : 'gcp_live')
  const base = {
    fixture: { label: 'Fixture mode', short: 'Fixture', tone: 'info' },
    gcp_dry_run: { label: 'GCP connected · dry-run guard (mutations blocked)', short: 'Guarded', tone: 'warn' },
    gcp_live: { label: 'GCP connected · live execution', short: 'LIVE', tone: 'bad' },
    gcp_disconnected: { label: 'GCP disconnected', short: 'GCP down', tone: 'bad' },
  }[id] || { label: id, short: id, tone: 'warn' }
  const live = id === 'gcp_live'
  return { id, ...base, label: m?.label || base.label, changesGcp: live, changesAws: live, detail: m?.detail || status.execution || '' }
}

// Notification for a scenario activation response.
export function runFeedback(r) {
  if (!r) return { kind: 'error', message: 'No response from the backend.' }
  if (r.status === 'DRY_RUN') return { kind: 'info', message: 'Dry-run preview only: no GCP changes were made, no activity ran and no scenario run was activated.' }
  if (r.status === 'ACTIVITY_FAILED') return { kind: 'error', message: `Scenario NOT executed (run ${r.run_id}): setup applied but no controlled activity step succeeded (${(r.activity_problems || []).map((p) => p.outcome).join(', ') || 'see the workspace'}). Reset the lab, fix the cause, run again.` }
  if (r.status === 'ACTIVITY_PARTIAL') return { kind: 'warn', message: `Scenario configured (run ${r.run_id}) but some activity steps failed (${(r.activity_problems || []).map((p) => p.outcome).join(', ')}); evidence may be incomplete.` }
  if (r.status === 'SETUP_FAILED') return { kind: 'error', message: `Scenario setup failed (run ${r.run_id}); the lab may be partially configured — reset it.` }
  const st = r.run?.status
  if (st === 'FAILED') return { kind: 'error', message: `Scenario run ${r.run_id} failed.` }
  if (st === 'WAITING_FOR_EVIDENCE') return { kind: 'info', message: `Scenario configured (run ${r.run_id}); waiting for Cloud Audit Logs evidence.` }
  if (st === 'DETECTED') return { kind: 'success', message: `Scenario started · run ${r.run_id} · evidence detected` }
  return { kind: 'warn', message: `Scenario run ${r.run_id || '?'} returned an unexpected status (${st || r.status || 'none'}); check the workspace.` }
}

export function remediationFeedback(r) {
  const tone = outcomeTone(r?.status)
  const msg = {
    SUCCEEDED: 'Remediation applied. Verify to measure the actual outcome.',
    DRY_RUN: 'Dry run complete — nothing changed; the run remains Approved.',
    PARTIAL: 'Remediation PARTIALLY applied — recovery required; verify, then roll back or reset.',
    FAILED: 'Remediation FAILED — some changes may have started; verify, then roll back or reset.',
  }[r?.status] || `Remediation status ${r?.status || 'unknown'}.`
  return { kind: tone, message: msg }
}

// Security and availability are reported separately: PASS + outage is not an overall success.
export function verificationFeedback(v) {
  const sec = v?.security_status
  const avail = v?.availability_status
  const kind = sec === 'FAIL' ? 'error' : sec === 'PASS' && avail === 'PASS' ? 'success' : 'warn'
  const outage = avail === 'FAIL' ? ' — legitimate service outage measured' : avail === 'UNKNOWN' ? ' — availability unknown' : ''
  return { kind, message: `Verification: security ${sec || 'UNKNOWN'}, availability ${avail || 'UNKNOWN'}${outage}` }
}

export function rollbackFeedback(r) {
  if (r?.status === 'SUCCEEDED') return { kind: 'success', message: 'Rolled back to the pre-remediation configuration.' }
  if (r?.status === 'DRY_RUN') return { kind: 'info', message: 'Rollback dry run: nothing changed.' }
  return { kind: outcomeTone(r?.status), message: `Rollback ${String(r?.status || 'unknown').toLowerCase()} — recovery required.` }
}

export function resetFeedback(r) {
  if (r?.outcome === 'RESET_VERIFIED') return { kind: 'success', message: `Lab reset verified${r.archived_run?.archived_run ? ` · run ${r.archived_run.archived_run} archived` : ''}${r.coordinated_workflow_id ? ' · waiting workflow cancelled' : ''}.` }
  if (r?.outcome === 'RESTORED_UNVERIFIED') return { kind: 'warn', message: 'Configuration restored, but live verification could not be confirmed — not a verified baseline. Run Reverify baseline or Reset again.' }
  if (r?.outcome === 'RESET_INCOMPLETE' || r?.outcome === 'RESET_FAILED') return { kind: 'error', message: `Reset ${r.outcome === 'RESET_FAILED' ? 'failed' : 'incomplete'} — recovery required. ${(r.warnings || [])[0] || ''}` }
  if (r?.status === 'SUCCEEDED') return { kind: 'success', message: `Lab reset verified${r.archived_run ? ` · run ${r.archived_run.archived_run} archived` : ''}.` }
  if (r?.status === 'DRY_RUN') return { kind: 'info', message: 'Reset dry-run preview only: no GCP changes were made; the active run was not archived.' }
  if (r?.status === 'RESTORED_UNVERIFIED') return { kind: 'warn', message: 'Configuration restored per the model, but live verification was unavailable — not a verified baseline.' }
  if (r?.status !== 'INCOMPLETE') return { kind: 'warn', message: `Reset returned an unexpected status (${r?.status || 'none'}).` }
  return { kind: 'warn', message: `Reset INCOMPLETE — configuration ${r?.configuration_restored}, sessions ${r?.known_sessions_contained}, live services ${r?.actual_service_availability ?? r?.legitimate_services_verified}.` }
}

// Strategy shown on Remediation: the Simulator's selection always wins; an approval for another strategy is a mismatch.
export function resolveRemediationStrategy({ selectedStrategyId, recommendedId, approval }) {
  const strategyId = selectedStrategyId || recommendedId || null
  const approvalFor = approval?.strategy_id || null
  const mismatch = !!(approval?.valid && approvalFor && strategyId && approvalFor !== strategyId)
  return { strategyId, mismatch, approvalApplies: !!(approval?.valid && approvalFor === strategyId) }
}
