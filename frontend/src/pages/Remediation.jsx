import { CheckCircle2, RotateCcw, ShieldCheck, Undo2, Zap } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api } from '../api/client'
import PolicyDiffViewer from '../components/containment/PolicyDiffViewer'
import GraphComparison from '../components/graph/GraphComparison'
import GraphLegend from '../components/graph/GraphLegend'
import { useResetLab } from '../components/layout/useResetLab'
import { scenarioNumber, shortTitle } from '../components/scenarios/meta'
import { isAutomatedWorkspace, WorkspaceGate, useScenario, useScopedAction } from '../components/scenarios/workspace'
import { remediationFeedback, resolveRemediationStrategy, rollbackFeedback, verificationFeedback } from '../lib/outcomes'
import { Button, ChangeList, ConfirmDialog, EmptyState, JsonBlock, LifecycleStatus, Notice, ResultBadge, SectionTitle, SkeletonRows, StatusDot, cx, fmtTime, pct } from '../components/ui'
import { useApi } from '../hooks/usePolling'
import { useScenarioGraph } from '../hooks/useScenarioGraph'

const APPROVABLE = new Set(['SIMULATED', 'APPROVED'])
const EXECUTED = new Set(['REMEDIATED', 'VERIFIED', 'PARTIALLY_CONTAINED', 'FAILED'])
const EXPECTED_CHECKS = ['Account validation', 'Resource allowlist and tags', 'Protected resource validation', 'Approval validity', 'Configuration snapshot', 'Environment revision']

function Facts({ items }) {
  return (
    <dl className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-x-6 gap-y-3 border-y border-line py-3 mb-6 text-xs">
      {items.map(([k, v]) => <div key={k} className="min-w-0"><dt className="t-meta">{k}</dt><dd className="mt-0.5 text-fg2 truncate">{v}</dd></div>)}
    </dl>
  )
}

function Timeline({ steps }) {
  return (
    <ol className="text-xs" aria-label="Execution timeline">
      {steps.map((s) => (
        <li key={s.label} className="grid grid-cols-[18px_1fr_auto] gap-2 py-1.5 items-baseline">
          <span className={cx('w-2 h-2 rounded-full mt-1', s.state === 'done' ? 'bg-ok' : s.state === 'failed' ? 'bg-bad' : s.state === 'skipped' ? 'bg-warn' : 'border border-line-strong')} aria-hidden />
          <span className={s.state === 'pending' ? 'text-muted' : 'text-fg'}>{s.label}{s.note && <span className="text-muted"> · {s.note}</span>}<span className="sr-only"> ({s.state})</span></span>
          <span className="mono text-muted">{s.at ? fmtTime(s.at) : ''}</span>
        </li>
      ))}
    </ol>
  )
}

export default function Remediation() {
  const { scenario, scenarioId, workspace, runId, simulationId, selectedStrategyId, status, mutationsAllowed, validity, workflow } = useScenario()
  const automated = isAutomatedWorkspace(status, workflow, scenarioId, runId)
  const reset = useResetLab()
  const action = useScopedAction()
  const busy = action.busy
  const [dialog, setDialog] = useState(null)
  const [grant, setGrant] = useState(null) // one-time token: memory only, cleared on any scope change
  const [rbPreview, setRbPreview] = useState(null)
  const st = useApi((s) => api.strategies(scenarioId, runId, s), [scenarioId, runId, simulationId], 0, { enabled: !!simulationId })
  const data = st.data?.simulation_id === simulationId ? st.data : null
  const approval = workspace?.approval
  // The Simulator's selection is the strategy under review; an approval for another strategy never stands in for it.
  const { strategyId, mismatch, approvalApplies } = resolveRemediationStrategy({ selectedStrategyId, recommendedId: data?.recommendation?.strategy_id, approval })
  useEffect(() => { setGrant(null); setRbPreview(null); setDialog(null) }, [scenarioId, runId, simulationId, strategyId])
  const chosen = data?.strategy_results.find((r) => r.strategy_id === strategyId)
  const before = useScenarioGraph(scenarioId, runId, 'attack', { enabled: !!workspace?.run })
  const predicted = useScenarioGraph(scenarioId, runId, 'predicted', { simulationId, strategyId, enabled: !!simulationId && !!strategyId })
  const actual = useScenarioGraph(scenarioId, runId, 'actual', { enabled: !!workspace?.run, interval: 8000 })
  const tokenValid = grant && approvalApplies && grant.action_id === approval.action_id && grant.binding.simulation_id === simulationId && grant.binding.strategy_id === strategyId
  // Execution and verification belong to the exact action that produced them.
  const executedStrategy = workspace?.execution?.strategy_id
  const execution = workspace?.execution || null
  const otherExecution = workspace?.execution && executedStrategy && executedStrategy !== strategyId ? workspace.execution : null
  const v = execution ? workspace?.verification : null
  const times = workspace?.run?.stage_times || {}
  const fixture = status?.mode === 'fixture'
  const live = status?.mode === 'aws' && !status?.dry_run
  // Staleness matters only before execution: an executed change itself changes the environment revision.
  const stale = !!validity?.stale && APPROVABLE.has(workspace?.status)

  const approve = async (approver) => {
    const r = await action.run('approve', () => api.approve(scenarioId, { run_id: runId, simulation_id: simulationId, strategy_id: strategyId, approved_by: approver, acknowledge: true }),
      () => ({ kind: 'success', message: 'Approval recorded for this exact strategy, simulation and revision.' }))
    if (r) setGrant({ action_id: r.id, approval_token: r.approval_token, binding: r.binding, safety_checks: r.safety_checks })
    setDialog(null)
  }
  const execute = () => action.run('execute', () => api.remediate(scenarioId, { action_id: grant.action_id, approval_token: grant.approval_token, binding: grant.binding }), remediationFeedback)
  const verify = () => action.run('verify', () => api.verify(scenarioId, runId), verificationFeedback)
  const openRollback = async () => { const r = await action.run('rbp', () => api.rollbackPreview(scenarioId, runId)); if (r) { setRbPreview(r); setDialog('rollback') } }
  const rollback = async (approver) => {
    await action.run('rollback', () => api.rollback(scenarioId, { run_id: runId, operation_token: rbPreview.operation_token, approved_by: approver, acknowledge: true }), rollbackFeedback)
    setDialog(null)
  }

  const checks = execution?.safety_checks?.length ? execution.safety_checks.map((c) => ({ name: c.check, status: c.status, detail: c.detail }))
    : grant?.safety_checks?.length ? grant.safety_checks.map((c) => ({ name: c.check, status: c.status, detail: c.detail })) : EXPECTED_CHECKS.map((n) => ({ name: n, status: 'PENDING' }))
  const execState = !execution ? 'pending' : execution.status === 'SUCCEEDED' ? 'done' : execution.status === 'DRY_RUN' ? 'skipped' : 'failed'
  const steps = [
    { label: 'Configuration reviewed', state: times.SIMULATED ? 'done' : 'pending', at: times.SIMULATED },
    { label: 'Approval recorded', state: approvalApplies || execution ? 'done' : 'pending', at: approvalApplies ? approval?.approved_at : null, note: approvalApplies ? `by ${approval.approved_by}` : null },
    { label: 'Snapshot captured', state: execution?.snapshot_reference ? 'done' : execution ? 'failed' : 'pending', note: execution?.snapshot_reference },
    { label: 'Remediation executed', state: execState, at: execution ? times.REMEDIATED : null, note: execution ? execution.status.toLowerCase() : null },
    { label: 'Environment refreshed', state: execution?.status === 'SUCCEEDED' ? 'done' : 'pending' },
    { label: 'Verification completed', state: v ? (v.security_status === 'PASS' ? 'done' : 'failed') : 'pending', at: v?.created_at, note: v ? `security ${v.security_status} · availability ${v.availability_status}` : null },
  ]
  const res = v?.result
  return (
    <div>
      <div className="flex flex-wrap items-end justify-between gap-3 mb-4">
        <div className="min-w-0">
          <div className="t-meta mb-1">Scenario {scenarioNumber(scenario)} · {shortTitle(scenario)}</div>
          <h1 className="t-title">Remediation</h1>
          <p className="text-fg2 mt-1">{automated ? 'Review the workflow’s containment and verification results.' : 'Review the exact configuration change, approve it, execute it, then verify the result.'}</p>
        </div>
        <LifecycleStatus status={workspace?.status} />
      </div>
      <Notice tone={fixture ? 'info' : live ? 'bad' : 'warn'} title={fixture ? 'Fixture execution.' : live ? 'Live AWS execution.' : 'AWS dry run.'} className="mb-4">
        {fixture ? 'Changes apply to the simulated lab state only.' : live ? 'Approved changes are applied to real IAM resources in the allowlisted lab account.' : 'No AWS configuration is changed; verification is not applicable to a dry run.'}
      </Notice>
      <WorkspaceGate what="remediation">
        {!simulationId && !EXECUTED.has(workspace?.status) ? (
          <EmptyState title="No remediation to review">Approval requires a current simulation of this run. Simulate on the Containment Simulator page.</EmptyState>
        ) : !data && simulationId ? <SkeletonRows rows={6} /> : (
          <>
            {mismatch && <Notice tone="warn" title="Approval mismatch." className="mb-4">The existing approval is for <span className="mono">{approval.strategy_id}</span>, not the strategy under review.
              It cannot authorize this strategy; execution is disabled until this strategy is approved.</Notice>}
            {stale && <Notice tone="warn" title="Stale simulation." className="mb-4">{validity.stale_reasons.join(', ').replaceAll('_', ' ')} — {validity.next_action}. Approval and execution are disabled.</Notice>}
            {approval?.expired && <Notice tone="warn" title="Approval expired." className="mb-4">Approve again to execute.</Notice>}
            {otherExecution && <Notice tone="info" title="Executed strategy differs from the selection." className="mb-4">This run executed <span className="mono">{otherExecution.strategy_id}</span> ({otherExecution.status.toLowerCase()}). The timeline and verification below describe that execution; the selected strategy's configuration and prediction are for inspection only.</Notice>}
            <Facts items={[
              ['Strategy', chosen?.title || '—'],
              ['Run', <span key="r"><span className="mono">{runId}</span> · {workspace.run.active ? 'active' : 'historical'}</span>],
              ['Simulation', <span key="s" className="mono">{simulationId || '—'}</span>],
              ['Approval', mismatch ? <StatusDot key="a" tone="warn">For another strategy</StatusDot> : approval ? (approval.valid ? <StatusDot key="a" tone="ok">Valid until {new Date(approval.expiry).toLocaleTimeString()}</StatusDot> : approval.consumed ? <StatusDot key="a" tone="neutral">Consumed by execution</StatusDot> : <StatusDot key="a" tone="warn">{approval.invalidated_reason}</StatusDot>) : execution ? <StatusDot key="a" tone="neutral">Consumed by execution</StatusDot> : <StatusDot key="a" tone="off">Not approved</StatusDot>],
              ['Risk reduction', <span key="rr" className="num">{pct(chosen?.risk_reduction)}</span>],
              ['Predicted disruption', <span key="d" className="num">{pct(chosen?.disruption)}</span>],
            ]} />
            <div className="grid xl:grid-cols-[minmax(0,1fr)_360px] gap-6 mb-8">
              <section aria-labelledby="diff-title" className="min-w-0">
                <SectionTitle meta={chosen ? `op digest ${chosen.op_digest}` : undefined}><span id="diff-title">Configuration changes</span></SectionTitle>
                {chosen && !chosen.execution_eligibility.eligible && <Notice tone="warn" title="Not executable." className="mb-3">{chosen.execution_eligibility.reason}</Notice>}
                {stale && <Notice tone="warn" title="Stale simulation." className="mb-3">The environment changed since simulation. Re-simulate before approving.</Notice>}
                <PolicyDiffViewer changes={chosen?.planned_changes} />
              </section>
              <aside className="space-y-6 min-w-0">
                <section aria-labelledby="sc-title">
                  <SectionTitle><span id="sc-title">Safety checks</span></SectionTitle>
                  <ul className="text-xs divide-y divide-line-subtle border-y border-line-subtle">{checks.map((c, i) => (
                    <li key={i} className="flex items-start justify-between gap-3 py-1.5"><span className="text-fg2 min-w-0">{c.name}{c.detail && <span className="block t-meta">{c.detail}</span>}</span><ResultBadge status={c.status} /></li>))}</ul>
                  {!execution && !grant && <p className="t-meta mt-1.5">Checks run on the backend at approval and again at execution.</p>}
                </section>
                <section aria-labelledby="ap-title">
                  <SectionTitle><span id="ap-title">Approval & execution</span></SectionTitle>
                  {!automated && <div className="flex flex-wrap gap-2">
                    <Button variant="primary" icon={CheckCircle2} loading={busy === 'approve'} disabled={!mutationsAllowed || !!busy || !chosen?.execution_eligibility.eligible || !APPROVABLE.has(workspace.status) || stale} onClick={() => setDialog('approve')}>
                      {approvalApplies ? 'Re-approve' : 'Approve this strategy'}</Button>
                    <Button variant={live ? 'danger' : 'secondary'} icon={Zap} loading={busy === 'execute'} disabled={!mutationsAllowed || !!busy || !tokenValid || stale || workspace.status !== 'APPROVED'} onClick={execute}>
                      {fixture ? 'Execute in fixture lab' : live ? 'Execute in AWS' : 'Execute dry run'}</Button>
                    <Button icon={ShieldCheck} loading={busy === 'verify'} disabled={!mutationsAllowed || !!busy || !EXECUTED.has(workspace.status) || !execution} onClick={verify}>Verify</Button>
                  </div>}
                  {!automated && approvalApplies && !tokenValid && workspace.status === 'APPROVED' && <p className="t-meta mt-2">The one-time approval token lives only in this page. Approve again to execute after a reload.</p>}
                  {approval && <details className="mt-3"><summary className="text-xs text-muted cursor-pointer hover:text-fg2">Approval binding</summary>
                    <div className="mt-2"><JsonBlock value={Object.fromEntries(['scenario_id', 'run_id', 'simulation_id', 'strategy_id', 'environment_revision', 'evidence_revision', 'expiry', 'op_digest'].map((k) => [k, approval[k]]))} maxHeight={200} /></div></details>}
                </section>
                <section aria-labelledby="tl-title">
                  <SectionTitle><span id="tl-title">Execution timeline</span></SectionTitle>
                  <Timeline steps={steps} />
                  {execution?.error && <p className="text-xs text-bad mt-2">{execution.error}</p>}
                </section>
              </aside>
            </div>

            <section aria-labelledby="ver-title" className="mb-8">
              <SectionTitle meta={res?.verification_confidence}><span id="ver-title">Verification</span></SectionTitle>
              {!v ? <p className="text-xs text-muted">{execution?.status === 'DRY_RUN' ? 'Not applicable: the dry run made no changes.' : 'Verification has not run. It probes dangerous access and legitimate services after execution.'}</p> : (
                <>
                  <dl className="text-xs divide-y divide-line-subtle border-y border-line-subtle max-w-3xl">
                    {[
                      ['Dangerous access', <ResultBadge key="1" status={v.security_status} label={v.security_status === 'PASS' ? 'Blocked (verified)' : undefined} />],
                      ['Remaining critical exposure', res.critical_assets_still_reachable?.length ? <span key="2" className="mono text-bad">{res.critical_assets_still_reachable.join(', ')}</span> : <span key="2" className="text-fg2">None</span>],
                      ['Document Service', <ResultBadge key="3" status={res.document_service} label={res.document_service === 'FAIL' ? 'Unavailable (outage)' : undefined} />],
                      ['Reporting Service', <ResultBadge key="4" status={res.reporting_service} label={res.reporting_service === 'FAIL' ? 'Unavailable (outage)' : undefined} />],
                      ['Disruption', <span key="5" className="num text-fg2">predicted {pct(v.predicted_disruption)} · actual {pct(v.actual_disruption)}</span>],
                      ['Prediction agreement', <ResultBadge key="6" status={res.prediction_matched} label={res.prediction_matched === 'PASS' ? 'Matched' : res.prediction_matched === 'FAIL' ? 'Differed' : undefined} />],
                      ['Remediation state', <LifecycleStatus key="7" status={workspace.status} />],
                    ].map(([k, val]) => <div key={k} className="grid grid-cols-[200px_1fr] gap-3 py-2"><dt className="text-muted">{k}</dt><dd>{val}</dd></div>)}
                  </dl>
                  {res.note && <p className="t-meta mt-2">{res.note}</p>}
                </>
              )}
            </section>
          </>
        )}
      </WorkspaceGate>

      {workspace?.run && (
        <section aria-labelledby="bpa-title" className="mb-8">
          <SectionTitle><span id="bpa-title">Before · predicted · actual</span></SectionTitle>
          <GraphComparison height={380} key={`${scenarioId}|${runId}`} layoutKey={`${scenarioId}|${runId}|${simulationId}`} diff={actual.data?.diff || predicted.data?.diff} panels={[
            { graph: before.data?.graph, label: 'Before', side: 'before', kind: 'attack snapshot', note: before.data?.reason },
            { graph: predicted.data?.overlay || predicted.data?.graph, label: 'Predicted', side: 'predicted', kind: 'simulation', note: predicted.data?.reason || 'No simulation for this run.' },
            { graph: actual.data?.overlay || actual.data?.graph, label: 'Actual', side: 'actual', kind: 'after verification', note: actual.data?.reason },
          ]} />
          <div className="mt-2"><GraphLegend diff /></div>
        </section>
      )}

      <section aria-labelledby="sec-title" className="border-t border-line pt-5">
        <SectionTitle><span id="sec-title">Recovery actions</span></SectionTitle>
        <div className="grid md:grid-cols-2 gap-6 text-xs">
          <div>
            <Button icon={Undo2} loading={busy === 'rbp'} disabled={!mutationsAllowed || !!busy || !EXECUTED.has(workspace?.status)} onClick={openRollback}>Roll back remediation…</Button>
            <p className="t-meta mt-1.5">Restores the pre-remediation snapshot of this run (may re-introduce the scenario's vulnerable configuration). Invalidates its simulation and approvals.</p>
          </div>
          <div>
            <Button icon={RotateCcw} loading={reset.busy} disabled={!!busy} onClick={reset.open}>Reset active lab…</Button>
            <p className="t-meta mt-1.5">Restores the allowlisted baseline, verifies it and archives the active run. Evidence and reports are preserved.</p>
          </div>
        </div>
      </section>

      <ConfirmDialog open={dialog === 'approve'} title={`Approve · ${chosen?.title || ''}`} confirmLabel="Record approval" busy={busy === 'approve'} onCancel={() => setDialog(null)} onConfirm={approve} icon={CheckCircle2} width={720}>
        <Notice tone={fixture ? 'info' : live ? 'bad' : 'warn'} title={fixture ? 'Fixture mode.' : live ? 'Live AWS.' : 'Dry run.'}>Execution mode once approved.</Notice>
        <p>Scenario {scenarioNumber(scenario)} · run <span className="mono">{runId}</span> · simulation <span className="mono">{simulationId}</span>. Predicted risk reduction {pct(chosen?.risk_reduction)}, disruption {pct(chosen?.disruption)}.</p>
        {chosen?.safety_warnings?.length > 0 && <ul className="text-xs text-warn list-disc pl-4 space-y-0.5">{chosen.safety_warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>}
        <ChangeList changes={chosen?.planned_changes} />
        <p className="text-xs text-muted">The approval is bound to the current environment and evidence revisions and op digest <span className="mono">{chosen?.op_digest}</span>; any change invalidates it.</p>
      </ConfirmDialog>
      <ConfirmDialog open={dialog === 'rollback'} title="Roll back remediation" danger confirmLabel="Roll back" busy={busy === 'rollback'} onCancel={() => setDialog(null)} onConfirm={rollback} icon={Undo2}>
        <p>Restores the configuration captured before execution. The run becomes Rolled back; its simulation and approvals are invalidated. Use Reset to return to the baseline.</p>
        {rbPreview?.warnings?.map((w, i) => <p key={i} className="text-xs text-warn">{w}</p>)}
        <ChangeList changes={rbPreview?.operations} />
      </ConfirmDialog>
      {reset.dialog}
    </div>
  )
}
