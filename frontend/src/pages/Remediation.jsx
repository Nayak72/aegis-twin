import { Ban, CheckCheck, FileCog, GitCompare, KeyRound, Network, Play, RotateCcw, ShieldCheck, Target, Undo2 } from 'lucide-react'
import { useState } from 'react'
import { api } from '../api/client'
import IncidentPicker from '../components/IncidentPicker'
import VerificationCard from '../components/VerificationCard'
import { Button, Card, ChangeList, ConfirmDialog, EmptyState, ErrorBox, IncidentStatus, Loading, PageHeader, Pill, StatusBadge, fmtTime, pct } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useApi } from '../hooks/usePolling'

const tokenKey = (id) => `aegis.approval.${id}`

export default function Remediation() {
  const { status, selectedIncident, selectedStrategy, tick, bump, notify } = useApp()
  const inc = useApi(() => (selectedIncident ? api.incident(selectedIncident) : Promise.resolve(null)), [selectedIncident, tick])
  const strat = useApi(() => (selectedIncident ? api.strategies(selectedIncident).catch((e) => (e.status === 404 ? null : Promise.reject(e))) : Promise.resolve(null)), [selectedIncident, tick])
  const [dialog, setDialog] = useState(null) // approve | execute | rollback | reset
  const [busy, setBusy] = useState(null)
  const [rollbackPreview, setRollbackPreview] = useState(null)
  const [resetPreview, setResetPreview] = useState(null)
  const [lastError, setLastError] = useState(null)
  const [lastExec, setLastExec] = useState(null)

  const d = inc.data
  const sim = strat.data
  const chosen = sim?.strategies.find((s) => s.result.strategy_id === selectedStrategy) || sim?.strategies.find((s) => s.recommended)
  const action = d?.actions?.length ? d.actions[d.actions.length - 1] : null
  const verification = d?.verifications?.length ? d.verifications[d.verifications.length - 1] : null
  const token = action ? sessionStorage.getItem(tokenKey(action.id)) : null
  const expired = action && new Date(action.approval_expires_at) < new Date()
  const canApprove = d && ['SIMULATED', 'APPROVED'].includes(d.status) && chosen?.applicable && !chosen?.result.simulation_only && !sim?.stale
  const canExecute = action && action.approval_status === 'APPROVED' && action.execution_status === 'PENDING' && token && !expired && d.status === 'APPROVED'
  const canVerify = action && ['SUCCEEDED', 'PARTIAL', 'FAILED'].includes(action.execution_status) && ['EXECUTED', 'VERIFIED', 'PARTIALLY_CONTAINED', 'FAILED'].includes(d.status)
  const canRollback = action && ['SUCCEEDED', 'PARTIAL'].includes(action.execution_status)
  const live = status?.mode === 'aws' && !status?.dry_run

  const wrap = async (key, fn) => {
    setBusy(key); setLastError(null)
    try { await fn() } catch (e) { setLastError(e); notify(e.message, 'error') } finally { setBusy(null); bump() }
  }
  const approve = (name) => wrap('approve', async () => {
    const r = await api.approve(selectedIncident, { strategy_id: chosen.result.strategy_id, approved_by: name, acknowledge: true })
    sessionStorage.setItem(tokenKey(r.id), r.approval_token)
    setDialog(null); notify(`Approved by ${name}; valid until ${fmtTime(r.approval_expires_at)}`, 'success')
  })
  const execute = () => wrap('execute', async () => {
    const r = await api.remediate(selectedIncident, { action_id: action.id, approval_token: token })
    setLastExec(r); setDialog(null)
    notify(`Execution ${r.status} (${r.mode})`, r.status === 'SUCCEEDED' ? 'success' : 'warn')
  })
  const verify = () => wrap('verify', async () => {
    const r = await api.verify(selectedIncident, { action_id: action.id })
    notify(`Verification: security ${r.security_status}, availability ${r.availability_status}`, r.security_status === 'PASS' ? 'success' : 'warn')
  })
  const openRollback = () => wrap('rollback-preview', async () => {
    setRollbackPreview(await api.rollback(selectedIncident, { action_id: action.id, preview_only: true })); setDialog('rollback')
  })
  const doRollback = (name) => wrap('rollback', async () => {
    const r = await api.rollback(selectedIncident, { action_id: action.id, operation_token: rollbackPreview.operation_token, approved_by: name, acknowledge: true })
    setDialog(null); notify(`Rollback ${r.status}`, 'warn')
  })
  const openReset = () => wrap('reset-preview', async () => { setResetPreview(await api.resetPreview({ reactivate_keys: true })); setDialog('reset') })
  const doReset = (name) => wrap('reset', async () => {
    const r = await api.reset({ operation_token: resetPreview.operation_token, approved_by: name, acknowledge: true, reactivate_keys: true })
    setDialog(null); notify(`Lab reset ${r.status}${r.baseline_verified ? ' – baseline verified' : ''}`, r.baseline_verified ? 'success' : 'warn')
  })
  const close = () => wrap('close', async () => { await api.closeIncident(selectedIncident); notify('Incident closed', 'success') })

  const exec = lastExec?.incident_id === selectedIncident ? lastExec : action?.execution_result?.status ? action.execution_result : null
  const v = verification?.result
  const before = d?.analysis?.attack

  return (
    <div className="space-y-4">
      <PageHeader title="Remediation & Verification" description="Human approval gate, backend-enforced safety checks, snapshot-backed execution, then fresh discovery and controlled-identity probes to verify the real outcome.">
        <IncidentPicker />
        <Button icon={RotateCcw} loading={busy === 'reset-preview'} onClick={openReset}>Lab reset…</Button>
      </PageHeader>
      <ErrorBox error={lastError} />
      {!selectedIncident ? <Card><EmptyState title="Select an incident" /></Card> : inc.error ? <ErrorBox error={inc.error} title="Incident unavailable" /> : !d ? <Loading /> : (<>
        <div className="grid lg:grid-cols-3 gap-4">
          <Card title="Selected incident & strategy" className="lg:col-span-2">
            <div className="flex flex-wrap gap-2 text-xs mb-3"><IncidentStatus status={d.status} /><Pill>#{d.id} {d.title}</Pill><Pill>{d.affected_identity}</Pill>
              <Pill className={live ? 'text-bad' : 'text-ok'}>{status?.execution}</Pill></div>
            {sim?.stale && ['SIMULATED', 'APPROVED'].includes(d.status) && (
              <p className="text-sm text-warn mb-2">The lab changed after this simulation – re-analyze and re-simulate on the Containment Simulator before approving.</p>
            )}
            {!sim ? <p className="text-sm text-muted">Simulate this incident first (Containment Simulator).</p> : !chosen ? null : (<>
              <div className="text-sm mb-1"><b>{chosen.result.title}</b> {chosen.recommended && <span className="text-warn text-xs">★ recommended</span>}</div>
              <p className="text-xs text-muted mb-2">{chosen.result.explanation}</p>
              <div className="text-xs mb-2">Targets: {chosen.result.targets.join(', ') || '—'} · predicted R {pct(chosen.risk_reduction)} · D {pct(chosen.disruption)}</div>
              <ChangeList changes={chosen.result.planned_changes} />
              {chosen.result.simulation_only && <p className="text-xs text-warn mt-2">Simulation-only baseline – cannot be executed.</p>}
            </>)}
          </Card>
          <Card title="Workflow">
            <div className="space-y-2">
              <Button className="w-full justify-center" variant="primary" icon={CheckCheck} disabled={!canApprove} onClick={() => setDialog('approve')}>1. Approve exact action</Button>
              <Button className="w-full justify-center" variant={live ? 'danger' : 'primary'} icon={Play} disabled={!canExecute} loading={busy === 'execute'} onClick={() => setDialog('execute')}>2. Execute{status?.mode === 'aws' ? (status.dry_run ? ' (dry-run)' : ' (LIVE)') : ' (fixture)'}</Button>
              <Button className="w-full justify-center" icon={ShieldCheck} disabled={!canVerify} loading={busy === 'verify'} onClick={verify}>3. Verify outcome</Button>
              <Button className="w-full justify-center" icon={Undo2} disabled={!canRollback} loading={busy === 'rollback-preview'} onClick={openRollback}>Rollback…</Button>
              <Button className="w-full justify-center" variant="ghost" disabled={!['VERIFIED', 'PARTIALLY_CONTAINED', 'FAILED', 'ROLLED_BACK'].includes(d.status)} loading={busy === 'close'} onClick={close}>Close incident</Button>
            </div>
            {action && (
              <div className="mt-3 text-xs space-y-0.5 border-t border-line pt-2">
                <div>Action #{action.id}: <b>{action.approval_status}</b> / <b>{action.execution_status}</b></div>
                <div className="text-muted">approved by {action.approved_by} · revision {action.environment_revision}</div>
                <div className={expired && action.execution_status === 'PENDING' ? 'text-bad' : 'text-muted'}>approval expires {fmtTime(action.approval_expires_at)}</div>
                {action.execution_status === 'PENDING' && !token && <div className="text-warn">Approval token not in this browser session – re-approve to execute.</div>}
              </div>
            )}
          </Card>
        </div>

        {exec && (
          <Card title="Execution result" subtitle={`${exec.execution_id} · ${exec.mode} · ${fmtTime(exec.timestamp)}`}>
            <div className="flex flex-wrap gap-2 items-center text-sm mb-2"><StatusBadge status={exec.status === 'SUCCEEDED' ? 'PASS' : exec.status === 'DRY_RUN' ? 'NOT_APPLICABLE' : 'FAIL'} label={exec.status} />
              <span className="text-xs text-muted">{exec.completed_changes?.length ?? 0}/{exec.planned_changes?.length ?? 0} changes completed · snapshot {exec.snapshot_reference || 'none'}</span></div>
            {exec.error && <p className="text-xs text-bad">{exec.error}</p>}
            <h4 className="text-xs uppercase text-muted mt-2 mb-1">Safety validation</h4>
            <ul className="text-xs space-y-0.5">{(exec.safety_checks || []).map((c, i) => <li key={i}><StatusBadge status={c.status} /> {c.check} – <span className="text-muted">{c.detail}</span></li>)}</ul>
          </Card>
        )}

        {v ? (
          <Card title="Post-remediation verification" subtitle={`${fmtTime(verification.created_at)} · confidence: ${v.verification_confidence} · ${v.mode === 'fixture' ? 'fixture-simulated probes against the remediated lab state' : 'live AWS probes with controlled identities'}`}>
            <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-3">
              <VerificationCard title="IAM configuration" icon={FileCog} status={v.critical_assets_still_reachable.length ? 'FAIL' : 'PASS'}>
                <div>Fresh discovery and twin rebuild after execution.</div>
                <div>Critical assets still reachable: <b className="text-fg">{v.critical_assets_still_reachable.join(', ') || 'none'}</b></div>
              </VerificationCard>
              <VerificationCard title="Attack-path reduction" icon={Network} status={v.graph_after.paths.length < (before?.paths.length || 0) || !v.graph_after.paths.length ? 'PASS' : 'FAIL'}>
                <div>Before: {before?.reachable_critical.length ?? '?'} critical asset(s), {before?.paths.length ?? '?'} path(s)</div>
                <div>After (actual): {v.critical_assets_still_reachable.length} critical asset(s), {v.graph_after.paths.length} path(s)</div>
              </VerificationCard>
              <VerificationCard title="Dangerous access check" icon={Target} status={v.security_objective}>
                {v.security_checks.length ? v.security_checks.map((c, i) => <div key={i}>{c.label}: <b className="text-fg">{c.outcome}</b> ({c.attempts} attempt{c.attempts > 1 ? 's' : ''})</div>) : <div>No dangerous paths to probe.</div>}
              </VerificationCard>
              <VerificationCard title="Document Service" icon={KeyRound} status={v.document_service}>
                <div>{v.service_checks.find((c) => c.service === 'document-service')?.detail}</div>
                {v.document_service === 'FAIL' && <div className="text-bad">Real outage{v.predicted_disruption ? ' (predicted by the simulation)' : ''}.</div>}
              </VerificationCard>
              <VerificationCard title="Reporting Service" icon={KeyRound} status={v.reporting_service}>
                <div>{v.service_checks.find((c) => c.service === 'reporting-service')?.detail}</div>
              </VerificationCard>
              <VerificationCard title="Prediction accuracy" icon={GitCompare} status={v.prediction_matched}>
                <div>Predicted residual critical: {(v.predicted_critical_after || []).join(', ') || 'none'} · actual: {v.critical_assets_still_reachable.join(', ') || 'none'}</div>
                <div>Predicted disruption {pct(v.predicted_disruption)} · actual measured {pct(v.actual_disruption)}</div>
              </VerificationCard>
            </div>
            <p className="text-xs text-muted mt-3">{v.note}</p>
          </Card>
        ) : canVerify ? <Card><EmptyState icon={ShieldCheck} title="Not verified yet">Run verification – it re-discovers the environment and probes with the controlled test identities.</EmptyState></Card> : null}

        {d.verifications.length > 1 && (
          <Card title="Verification history">
            <ul className="text-xs space-y-1">{d.verifications.map((x) => <li key={x.id}>#{x.id} {fmtTime(x.created_at)} · security <StatusBadge status={x.security_status} /> · availability <StatusBadge status={x.availability_status} /></li>)}</ul>
          </Card>
        )}
      </>)}

      <ConfirmDialog open={dialog === 'approve'} title="Approve containment action" busy={busy === 'approve'} onCancel={() => setDialog(null)} onConfirm={approve} confirmLabel="Approve">
        {chosen && (<>
          <p>Strategy: <b>{chosen.result.title}</b> for incident #{d?.id}. Approval is bound to this exact strategy, these targets, environment revision <span className="mono">{sim?.environment_revision}</span> and expires after a short window.</p>
          <ChangeList changes={chosen.result.planned_changes} />
          {chosen.result.safety_warnings.map((w, i) => <p key={i} className="text-warn text-xs">⚠ {w}</p>)}
        </>)}
      </ConfirmDialog>
      <ConfirmDialog open={dialog === 'execute'} title={live ? 'Execute LIVE change in AWS lab' : 'Execute approved action'} danger={live} requireName={false}
        busy={busy === 'execute'} onCancel={() => setDialog(null)} onConfirm={execute} confirmLabel={live ? 'Execute in AWS lab' : 'Execute'}>
        <p>{status?.mode === 'fixture' ? 'Fixture mode: the simulated lab configuration will be changed. No AWS API calls are made.' : status?.dry_run ? 'Dry-run: the planned change is validated and recorded but no AWS mutation is performed.' : 'This performs real IAM changes on the designated lab identities after account, allowlist, tag and snapshot checks.'}</p>
        <ChangeList changes={action?.planned_changes?.described} />
      </ConfirmDialog>
      <ConfirmDialog open={dialog === 'rollback'} title="Roll back remediation" danger busy={busy === 'rollback'} onCancel={() => setDialog(null)} onConfirm={doRollback} confirmLabel="Roll back">
        {rollbackPreview && (<>
          {rollbackPreview.warnings.map((w, i) => <p key={i} className="text-warn text-xs">⚠ {w}</p>)}
          <ChangeList changes={rollbackPreview.operations} />
        </>)}
      </ConfirmDialog>
      <ConfirmDialog open={dialog === 'reset'} title="Reset lab to approved baseline" busy={busy === 'reset'} onCancel={() => setDialog(null)} onConfirm={doReset} confirmLabel="Reset lab">
        {resetPreview && (<>
          <p className="text-xs text-muted">{resetPreview.preserves} {resetPreview.terraform_hint || ''}</p>
          {resetPreview.already_baseline ? <p className="text-ok text-sm">The lab already matches the approved baseline.</p> : <ChangeList changes={resetPreview.operations} />}
          {resetPreview.operations.some((o) => o.op === 'set_access_key_status') && <p className="text-warn text-xs flex gap-1"><Ban size={12} />Includes re-activation of designated controlled lab credentials.</p>}
        </>)}
      </ConfirmDialog>
    </div>
  )
}
