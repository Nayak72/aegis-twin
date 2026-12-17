import { ChevronDown, FileText, History, LogIn, LogOut, RotateCcw, ShieldAlert, ShieldCheck, Square } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useApp } from '../../context/AppContext'
import { LAB_HEALTH, isActive, outcomeLabel, stageLabel, timelineSteps, workflowTone } from '../../lib/workflow'
import { Button, ChangeList, ConfirmDialog, Dialog, Notice, StatusDot, cx, pct } from '../ui'
import { useResetLab } from '../layout/useResetLab'

const STEP_DOT = { COMPLETED: 'bg-ok', SKIPPED: 'bg-muted', RUNNING: 'bg-accent', FAILED: 'bg-bad', BLOCKED: 'bg-bad', CANCELLED: 'bg-warn', PENDING: 'border border-line-strong' }

export function AuthorizationDialog({ open, onClose }) {
  const { activeWorkflow, authorizeWorkflow, busyAction, fixture } = useApp()
  const p = activeWorkflow?.pending_authorization || {}
  const containment = p.purpose === 'containment'
  const [maxDisruption, setMaxDisruption] = useState(null)
  const disruption = typeof p.disruption === 'number' ? p.disruption : null
  const envelope = maxDisruption ?? (disruption != null ? Math.min(1, Math.ceil(disruption * 100) / 100) : 0.3)
  const confirm = async (name) => {
    const body = containment
      ? { purpose: 'containment', approved_by: name, simulation_id: p.simulation_id, strategy_id: p.strategy_id, max_disruption: envelope }
      : { purpose: 'scenario_activation', approved_by: name }
    const r = await authorizeWorkflow(body)
    if (r) onClose()
  }
  return (
    <ConfirmDialog open={open} onCancel={onClose} onConfirm={confirm} busy={busyAction === 'authorize'} danger={!fixture} width={760} icon={ShieldAlert}
      title={containment ? `Authorize containment · ${p.strategy_title || p.strategy_id || ''}` : 'Authorize scenario activation'}
      confirmLabel={containment ? 'Authorize containment' : 'Authorize activation'}>
      <Notice tone="bad" title="Live Firebase Spark change.">The workflow revalidates this authorization (operator session, Firebase ADC principal, revisions, exact operation digest, expiry) at {containment ? 'VALIDATING_CONTAINMENT_AUTHORIZATION' : 'VALIDATING_ACTIVATION_AUTHORIZATION'} before any change. Drift or new evidence invalidates it and the workflow pauses again.</Notice>
      {p.reason && <p className="text-xs text-warn">Why it paused: {p.reason}</p>}
      {containment ? <>
        <p>Run <span className="mono">{p.run_id}</span> · simulation <span className="mono">{p.simulation_id}</span> · predicted disruption <span className="num">{pct(disruption)}</span></p>
        {disruption != null && disruption >= 0.5 && <Notice tone="warn" title="Legitimate service disruption.">This containment is predicted to disrupt a legitimate service (e.g. Scenario 4: Document Service, weighted 80%). Reporting Service is expected to stay available.</Notice>}
        <ChangeList changes={p.planned_changes} />
        <label className="block text-xs">Maximum authorized disruption
          <input type="number" min={0} max={1} step={0.05} value={envelope} onChange={(e) => setMaxDisruption(Number(e.target.value))}
            className="ml-2 w-20 h-7 rounded-md bg-panel2 border border-line px-2 num" aria-label="Maximum authorized disruption" /></label>
      </> : <>
        <div><div className="t-label mb-1.5">Baseline restoration</div><ChangeList changes={p.baseline_restoration} /></div>
        <div><div className="t-label mb-1.5">Scenario setup</div><ChangeList changes={p.scenario_setup} /></div>
      </>}
      <p className="text-xs text-muted">Operation digest <span className="mono">{p.operation_digest || p.activation_digest}</span> · environment revision <span className="mono">{p.environment_revision}</span></p>
    </ConfirmDialog>
  )
}

export function OperatorSignIn() {
  const { signInOpen, setSignInOpen, loginOperator, operatorSession } = useApp()
  const [name, setName] = useState('')
  const [secret, setSecret] = useState('')
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)
  const submit = async (e) => {
    e.preventDefault()
    setBusy(true); setError(null)
    try { await loginOperator(name.trim(), secret); setSecret('') } catch (err) { setError(err.message) } finally { setBusy(false) }
  }
  return (
    <Dialog open={signInOpen} onClose={() => setSignInOpen(false)} title="Operator sign-in" icon={LogIn} width={440}>
      <form onSubmit={submit} className="space-y-3">
        <p className="text-xs text-muted">Live Firebase changes require an authenticated operator session ({operatorSession?.auth_method || 'shared operator secret'}). The session is an HttpOnly cookie; nothing is stored in the browser.</p>
        <label className="block text-xs">Operator name<input data-autofocus value={name} onChange={(e) => setName(e.target.value)} autoComplete="username"
          className="mt-1 w-full h-8 rounded-md bg-panel2 border border-line px-2.5 text-[13px]" /></label>
        <label className="block text-xs">Operator secret<input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="current-password"
          className="mt-1 w-full h-8 rounded-md bg-panel2 border border-line px-2.5 text-[13px]" /></label>
        {error && <p className="text-xs text-bad" role="alert">{error}</p>}
        <div className="flex justify-end gap-2"><Button variant="ghost" type="button" onClick={() => setSignInOpen(false)}>Cancel</Button>
          <Button variant="primary" type="submit" loading={busy} disabled={!name.trim() || !secret}>Sign in</Button></div>
      </form>
    </Dialog>
  )
}

export function OperatorBadge() {
  const { fixture, operatorSession, setSignInOpen, logoutOperator } = useApp()
  if (fixture || !operatorSession) return null
  return operatorSession.authenticated
    ? <span className="inline-flex items-center gap-1.5"><StatusDot tone="ok">{operatorSession.operator_name}</StatusDot>
      <button type="button" className="text-muted hover:text-fg" onClick={logoutOperator} aria-label="Sign out"><LogOut size={13} /></button></span>
    : <button type="button" onClick={() => setSignInOpen(true)} className="inline-flex items-center gap-1 text-accent hover:underline"><LogIn size={13} />Sign in</button>
}

function RecoveryBanner() {
  const { labHealth, recovery, reverifyBaseline, busyAction, eligibility } = useApp()
  const reset = useResetLab()
  if (labHealth !== 'RECOVERY_REQUIRED' && labHealth !== 'BASELINE_UNVERIFIED') return reset.dialog
  const uncertain = recovery?.uncertain_intents?.length || 0
  return (
    <div role="alert" data-testid="recovery-banner" className="shrink-0 border-b border-bad/35 bg-bad-muted px-3 md:px-5 py-1.5 text-xs flex flex-wrap items-center gap-3">
      <span className="font-medium text-bad">{LAB_HEALTH[labHealth][1]}.</span>
      <span className="text-fg2 flex-1 min-w-0">{recovery?.reason || 'The lab state is not verified.'}{uncertain ? ` ${uncertain} external operation(s) have an unknown outcome; only Lab Reset can resolve them.` : ''} New scenarios are blocked until this is resolved.</span>
      <Button size="sm" icon={ShieldCheck} loading={busyAction === 'reverify'} disabled={!!busyAction || uncertain > 0} onClick={reverifyBaseline}
        title={uncertain ? 'Unknown operation outcomes cannot be cleared by a read-only check' : 'Read-only re-verification of the baseline'}>Reverify baseline</Button>
      <Button size="sm" variant="danger" icon={RotateCcw} loading={reset.busy} disabled={!!busyAction || !eligibility.can_reset} onClick={reset.open}>Lab Reset…</Button>
      {reset.dialog}
    </div>
  )
}

function HistoricalBanner() {
  const { viewMode, viewedRunId, returnToActiveRun, activeRunId, activeWorkflowId } = useApp()
  if (viewMode !== 'historical') return null
  return (
    <div role="status" data-testid="historical-banner" className="shrink-0 border-b border-info/30 bg-info/10 px-3 md:px-5 py-1 text-xs flex items-center gap-3">
      <History size={13} className="text-info" aria-hidden /><span className="text-fg2">Viewing historical run <span className="mono">{viewedRunId}</span> · read-only.</span>
      {(activeRunId || activeWorkflowId) && <button type="button" className="text-accent underline" onClick={returnToActiveRun}>Return to Active Run</button>}
      {!(activeRunId || activeWorkflowId) && <button type="button" className="text-accent underline" onClick={returnToActiveRun}>Back to current view</button>}
    </div>
  )
}

export function WorkflowTimeline() {
  const { workflow, scenarios, cancelWorkflow, busyAction, contextError } = useApp()
  const [expanded, setExpanded] = useState(false)
  const [authOpen, setAuthOpen] = useState(false)
  if (!workflow) return null
  const sc = scenarios.find((s) => s.id === workflow.scenario_id)
  const active = isActive(workflow)
  const tone = workflowTone(workflow)
  const awaiting = workflow.status === 'WAITING_FOR_AUTHORIZATION'
  const steps = timelineSteps(workflow)
  return (
    <div data-testid="workflow-timeline" className="shrink-0 border-b border-line-subtle bg-bg px-3 md:px-5 py-1.5 text-xs">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <StatusDot tone={tone} pulse={active && !awaiting}>{active ? 'Workflow' : 'Last workflow'}</StatusDot>
        <span className="text-fg2 truncate max-w-[260px]">{sc ? `${sc.number} · ${sc.title}` : workflow.scenario_id}</span>
        <span className="text-muted" data-testid="workflow-stage">{stageLabel(workflow.stage)}</span>
        <div className="w-28 h-1.5 rounded-full bg-panel2 overflow-hidden" role="progressbar" aria-valuenow={workflow.progress_pct} aria-valuemin={0} aria-valuemax={100} aria-label="Workflow progress">
          <div className={cx('h-full', tone === 'bad' ? 'bg-bad' : tone === 'warn' ? 'bg-warn' : tone === 'ok' ? 'bg-ok' : 'bg-accent')} style={{ width: `${workflow.progress_pct || 0}%` }} />
        </div>
        <span className="num text-muted">{workflow.progress_pct || 0}%</span>
        <span className={cx('font-medium', tone === 'bad' && 'text-bad', tone === 'warn' && 'text-warn', tone === 'ok' && 'text-ok')} data-testid="workflow-outcome">{outcomeLabel(workflow)}</span>
        {workflow.error_message && !active && <span className="text-muted truncate max-w-[360px]" title={workflow.error_message}>· {workflow.error_message}</span>}
        <div className="flex-1" />
        {awaiting && <Button size="sm" variant="primary" icon={ShieldAlert} onClick={() => setAuthOpen(true)}>Review & authorize</Button>}
        {active && <Button size="sm" variant="ghost" icon={Square} loading={busyAction === 'cancel'} disabled={!!busyAction} onClick={() => cancelWorkflow()}>Cancel</Button>}
        {workflow.stage === 'REPORT_READY' && <Link className="inline-flex items-center gap-1 text-accent hover:underline" to={`/reports?workflow=${workflow.workflow_id}`}><FileText size={12} />Report</Link>}
        <button type="button" aria-expanded={expanded} onClick={() => setExpanded(!expanded)} className="text-muted hover:text-fg inline-flex items-center gap-1">
          Stages<ChevronDown size={12} className={expanded ? 'rotate-180' : ''} /></button>
      </div>
      {contextError && <p className="text-warn mt-1">Lab context unavailable: {contextError.message}. Showing the last state received.</p>}
      {!active && workflow.error_code && <div className="mt-2 text-fg2" role="alert">
        <span className="font-medium">Workflow {workflow.workflow_id}</span>
        {' · '}Failed stage: {stageLabel(steps.find((s) => s.status === 'FAILED' || s.status === 'BLOCKED')?.id || workflow.stage)}
        {' · '}Code: <span className="mono">{workflow.error_code}</span>
        <p className="mt-1">{workflow.error_message || 'See the workflow report for details.'}</p>
        {workflow.recovery_required && <p className="mt-1 text-warn">Baseline restoration or recovery verification is required before another scenario.</p>}
      </div>}
      {expanded && <ol className="mt-2 grid sm:grid-cols-2 lg:grid-cols-4 gap-x-6 gap-y-1" aria-label="Workflow stages">
        {steps.map((s) => <li key={s.id} className="flex items-center gap-2 min-w-0">
          <span className={cx('w-2 h-2 rounded-full shrink-0', STEP_DOT[s.status] || STEP_DOT.PENDING)} aria-hidden />
          <span className={cx('truncate', s.status === 'PENDING' ? 'text-muted' : 'text-fg2')} title={s.error || undefined}>{s.label}</span>
          <span className="sr-only">({s.status})</span><span className="t-meta">{s.status === 'PENDING' ? '' : s.status.toLowerCase()}</span>
        </li>)}
      </ol>}
      <AuthorizationDialog open={authOpen} onClose={() => setAuthOpen(false)} />
    </div>
  )
}

export default function LabControlBar() {
  const { lab, fixture } = useApp()
  return (
    <>
      {lab && !fixture && lab.dry_run_blocked && <div role="status" data-testid="dry-run-banner" className="shrink-0 border-b border-warn/35 bg-warn-muted px-3 md:px-5 py-1.5 text-xs">
        <span className="font-medium text-warn mr-1">AEGIS_DRY_RUN=true.</span><span className="text-fg2">Live Firebase mode fails closed: scenario starts, containment, rollback and Lab Reset are blocked (409 dry_run_blocked). Read-only discovery and reports stay available.</span></div>}
      <RecoveryBanner />
      <WorkflowTimeline />
      <HistoricalBanner />
    </>
  )
}
