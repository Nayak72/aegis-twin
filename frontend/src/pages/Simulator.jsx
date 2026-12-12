import { ArrowRight, FlaskConical, Star } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api } from '../api/client'
import GraphChangeSummary from '../components/graph/GraphChangeSummary'
import GraphComparison from '../components/graph/GraphComparison'
import GraphInspector from '../components/graph/GraphInspector'
import GraphLegend from '../components/graph/GraphLegend'
import { displayName } from '../components/graph/graphStyles'
import { scenarioNumber, shortTitle } from '../components/scenarios/meta'
import { isAutomatedWorkspace, WorkspaceGate, useScenario, useScopedAction } from '../components/scenarios/workspace'
import { Bar, Button, EmptyState, ErrorState, LifecycleStatus, Notice, SectionTitle, SkeletonRows, StatusDot, cx, pct } from '../components/ui'
import { useApi } from '../hooks/usePolling'

const SIMULATABLE = new Set(['ANALYZED', 'SIMULATED', 'APPROVED', 'PARTIALLY_CONTAINED', 'FAILED', 'ROLLED_BACK'])
const SVC_TONE = { operational: 'ok', degraded: 'warn', unavailable: 'bad', stopped: 'off', unknown: 'warn' }

export function StrategyTable({ results, selected, onSelect }) {
  const onKey = (e, id) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(id) } }
  return (
    <div className="overflow-x-auto border border-line rounded-lg bg-panel">
      <table className="w-full text-xs" aria-label="Containment strategies">
        <thead className="text-muted text-left border-b border-line-subtle"><tr>
          <th scope="col" className="py-2 pl-4 pr-3 font-medium">Strategy</th>
          <th scope="col" className="pr-3 font-medium text-right w-[150px]">Risk reduction</th>
          <th scope="col" className="pr-3 font-medium text-right w-[150px]">Disruption</th>
          <th scope="col" className="pr-3 font-medium hidden lg:table-cell">Remaining critical</th>
          <th scope="col" className="pr-3 font-medium text-right whitespace-nowrap">Cost S</th>
          <th scope="col" className="pr-4 font-medium hidden md:table-cell">Applicability</th>
        </tr></thead>
        <tbody>
          {results.map((r) => (
            <tr key={r.strategy_id} tabIndex={0} aria-selected={selected === r.strategy_id} onClick={() => onSelect(r.strategy_id)} onKeyDown={(e) => onKey(e, r.strategy_id)}
              className={cx('border-b border-line-subtle last:border-0 cursor-pointer outline-none focus-visible:bg-hover transition-colors transition-std',
                selected === r.strategy_id ? 'bg-selected' : 'hover:bg-hover/60', !r.applicability.applicable && 'text-muted')}>
              <td className="py-2.5 pl-4 pr-3">
                <div className="flex items-center gap-1.5 font-medium text-[13px] text-fg">{r.recommended && <Star size={12} className="text-accent fill-accent shrink-0" aria-label="Recommended" />}{r.title}</div>
                <div className="t-meta">{r.type.replaceAll('_', ' ').toLowerCase()}{r.simulation_only ? ' · simulation only' : ''}</div>
              </td>
              <td className="pr-3"><div className="flex items-center gap-2 justify-end"><Bar value={r.risk_reduction} tone="ok" label={`Risk reduction ${pct(r.risk_reduction)}`} /><span className="num w-9 text-right text-fg2">{pct(r.risk_reduction)}</span></div></td>
              <td className="pr-3"><div className="flex items-center gap-2 justify-end">{r.applicability.applicable ? <><Bar value={r.disruption} tone="warn" label={`Disruption ${pct(r.disruption)}`} /><span className="num w-9 text-right text-fg2">{pct(r.disruption)}</span></> : <span className="text-muted">n/a</span>}</div></td>
              <td className="pr-3 hidden lg:table-cell">{r.critical_after == null ? <span className="text-muted">n/a</span> : r.critical_after.length ? <span className="mono text-bad">{r.critical_after.map(displayName).join(', ')}</span> : <span className="text-fg2">None predicted</span>}</td>
              <td className="pr-3 text-right num text-fg">{r.score == null ? '—' : r.score.toFixed(2)}</td>
              <td className="pr-4 hidden md:table-cell">{r.execution_eligibility.eligible ? <StatusDot tone="neutral">Executable</StatusDot> : <span className="text-muted">{r.execution_eligibility.reason}</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export default function Simulator() {
  const { scenario, scenarioId, workspace, runId, simulationId, selectedStrategyId, setSelectedStrategyId, mutationsAllowed, validity, status, workflow } = useScenario()
  const automated = isAutomatedWorkspace(status, workflow, scenarioId, runId)
  const nav = useNavigate()
  const action = useScopedAction()
  const [selection, setSelection] = useState(null)
  const st = useApi((s) => api.strategies(scenarioId, runId, s), [scenarioId, runId, simulationId], 0, { enabled: !!simulationId })
  const data = st.data && st.data.simulation_id === simulationId ? st.data : null
  const chosenId = selectedStrategyId || data?.recommendation?.strategy_id
  const chosen = data?.strategy_results.find((r) => r.strategy_id === chosenId)
  useEffect(() => setSelection(null), [chosenId, simulationId])
  const canSim = mutationsAllowed && SIMULATABLE.has(workspace?.status)
  const run = () => action.run('simulate', () => api.simulate(scenarioId, runId), () => ({ kind: 'success', message: 'Simulation complete' }))
  // One canonical layout for the whole simulation: before graph + every strategy's predicted graph.
  const layoutGraphs = useMemo(() => (data ? [data.before_graph, ...data.strategy_results.map((r) => r.predicted_graph).filter(Boolean)] : []), [data])
  const v = validity || data?.validity
  const completedExecution = workspace?.execution?.status === 'SUCCEEDED' && ['REMEDIATED', 'VERIFIED', 'PARTIALLY_CONTAINED'].includes(workspace?.status)
  const STALE_TEXT = { environment_changed: 'environment changed', evidence_changed: 'evidence changed', session_context_changed: 'role-session context changed',
    identity_changed: 'affected identity changed', dependencies_changed: 'service dependencies changed', run_not_active: 'scenario no longer active' }
  const after = chosen?.diff_overlay || chosen?.predicted_graph
  const inspectGraph = selection?.side === 'before' ? data?.before_graph : after
  const before = data?.strategy_results.find((r) => r.critical_before)?.critical_before || []
  return (
    <div>
      <div className="flex flex-wrap items-end justify-between gap-3 mb-5">
        <div className="min-w-0">
          <div className="t-meta mb-1">Scenario {scenarioNumber(scenario)} · {shortTitle(scenario)}</div>
          <h1 className="t-title">Containment Simulator</h1>
          <p className="text-fg2 mt-1">Security gained versus legitimate service disrupted, computed on an immutable copy of the environment.</p>
        </div>
        {!automated && <Button variant={simulationId ? 'secondary' : 'primary'} icon={FlaskConical} loading={action.busy === 'simulate'} disabled={!canSim} onClick={run}
          title={mutationsAllowed ? undefined : 'Historical run: read-only'}>{simulationId ? 'Re-simulate' : 'Run simulation'}</Button>}
      </div>
      <WorkspaceGate what="the simulator">
        {!simulationId ? (
          <EmptyState title={workspace?.analysis ? 'No simulation for this run' : 'Analysis is required before simulation'}>
            {automated ? 'Strategy comparisons will appear as the workflow progresses.' : workspace?.analysis ? 'Run the simulation to compare containment strategies.' : 'Analyze the scenario on the Attack Analysis page first.'}
          </EmptyState>
        ) : (
          <>
            <ErrorState error={st.error} title="Strategies could not be loaded" />
            {!data ? <SkeletonRows rows={5} /> : (
              <>
                <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-muted border-y border-line py-2.5 mb-5">
                  <span>Critical exposure before <span className={cx('num font-medium', before.length ? 'text-bad' : 'text-fg2')}>{before.length}</span></span>
                  <LifecycleStatus status={workspace.status} />
                  <span>simulation <span className="mono text-fg2">{data.simulation_id}</span></span>
                  <span>source revision <span className="mono text-fg2">{data.environment_revision}</span></span>
                  <span>evaluated <span className="mono text-fg2">{data.evaluation_timestamp}</span></span>
                  <span className="mono">S = 0.7(1 − R) + 0.3D</span>
                </div>
                {v?.stale && !completedExecution && <Notice tone="warn" title="Stale simulation." className="mb-4">
                  {v.stale_reasons.map((r) => STALE_TEXT[r] || r).join(', ')} since this simulation. Approval is refused — {v.next_action}.</Notice>}
                {v?.stale && completedExecution && <Notice tone="info" title="Earlier simulation." className="mb-4">These predictions use the configuration captured before containment. The environment has since changed; inspect the actual result in Remediation.</Notice>}
                <div className="grid 2xl:grid-cols-[minmax(0,1fr)_380px] gap-4 mb-6">
                  <StrategyTable results={data.strategy_results} selected={chosenId} onSelect={setSelectedStrategyId} />
                  <section aria-labelledby="rec-title" className="text-xs">
                    <h2 id="rec-title" className="t-h3 mb-1.5">Recommendation</h2>
                    <p className="text-fg2 leading-relaxed">{data.recommendation.explanation}</p>
                  </section>
                </div>
                {chosen && (
                  <>
                    <section aria-labelledby="cmp-title" className="mb-6">
                      <SectionTitle meta={chosen.title}><span id="cmp-title">Before vs predicted after</span></SectionTitle>
                      {chosen.predicted_graph ? (
                        <GraphComparison key={`${scenarioId}|${runId}|${simulationId}`} diff={chosen.graph_diff} onSelect={setSelection} selection={selection}
                          layoutGraphs={layoutGraphs} layoutKey={`${scenarioId}|${runId}|${simulationId}`}
                          panels={[{ graph: data.before_graph, label: 'Before containment', side: 'before', kind: 'simulation source' },
                            { graph: after, label: 'Predicted after containment', side: 'after', kind: 'prediction — not verified' }]} />
                      ) : <Notice tone="info" title="No predicted graph.">{chosen.applicability.reason || 'This strategy is not applicable.'}</Notice>}
                      <div className="mt-2"><GraphLegend diff /></div>
                    </section>
                    <div className="grid lg:grid-cols-3 gap-6 mb-6">
                      <section aria-labelledby="chg-title" className="min-w-0">
                        <SectionTitle><span id="chg-title">Relationship changes</span></SectionTitle>
                        <GraphChangeSummary diff={chosen.graph_diff} before={data.before_graph} after={after} />
                      </section>
                      <section aria-labelledby="svc-title" className="min-w-0">
                        <SectionTitle><span id="svc-title">Service impact</span></SectionTitle>
                        <table className="w-full text-xs"><thead className="text-muted text-left border-b border-line"><tr><th scope="col" className="py-1.5 font-medium">Service</th><th scope="col" className="font-medium">Before</th><th scope="col" className="font-medium">Predicted</th></tr></thead>
                          <tbody>{chosen.service_diff.map((s) => (
                            <tr key={s.id} className="border-b border-line-subtle"><td className="py-2 text-fg2">{s.name}</td>
                              <td><StatusDot tone={SVC_TONE[s.before] || 'warn'}>{s.before}</StatusDot></td><td><StatusDot tone={SVC_TONE[s.after] || 'warn'}>{s.after}</StatusDot></td></tr>))}</tbody></table>
                        <p className="t-meta mt-2">Predicted disruption <span className="num text-fg2">{pct(chosen.disruption)}</span> of weighted legitimate service.</p>
                      </section>
                      <section aria-labelledby="res-title" className="min-w-0 text-xs">
                        <SectionTitle><span id="res-title">Residual exposure</span></SectionTitle>
                        {chosen.residual_paths?.length ? <ul className="space-y-1">{chosen.residual_paths.map((p, i) => <li key={i} className="text-bad">{p.map(displayName).join(' → ')}</li>)}</ul>
                          : chosen.applicability.applicable ? <p className="text-fg2">No modelled attack path remains (prediction).</p> : <p className="text-muted">Not applicable.</p>}
                        {chosen.unknown_outcomes?.length > 0 && <p className="text-warn mt-2">Unknown outcome for {chosen.unknown_outcomes.join(', ')}.</p>}
                        {chosen.safety_warnings?.length > 0 && <ul className="mt-3 space-y-1 text-warn list-disc pl-4">{chosen.safety_warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>}
                      </section>
                    </div>
                    {selection && <section aria-label="Inspector" className="mb-6 rounded-lg border border-line bg-panel p-4 max-w-xl">
                      <GraphInspector graph={inspectGraph} selection={selection} diff={selection.side === 'before' ? null : chosen.graph_diff} snapshotLabel={selection.side === 'before' ? 'before' : 'predicted'} onClose={() => setSelection(null)} onSelect={(s) => setSelection(s && { ...s, side: selection.side })} />
                    </section>}
                    <div className="sticky bottom-0 z-30 -mx-3 sm:-mx-5 md:-mx-6 lg:-mx-7 px-3 sm:px-5 md:px-6 lg:px-7 py-3 bg-bg/95 border-t border-line flex flex-wrap items-center gap-x-6 gap-y-2 text-xs">
                      <span className="font-medium text-[13px] text-fg">{chosen.title}</span>
                      <span>R <span className="num text-fg2">{pct(chosen.risk_reduction)}</span></span>
                      <span>D <span className="num text-fg2">{pct(chosen.disruption)}</span></span>
                      <span>S <span className="num text-fg2">{chosen.score == null ? '—' : chosen.score.toFixed(2)}</span></span>
                      {!chosen.execution_eligibility.eligible && <span className="text-muted">{chosen.execution_eligibility.reason}</span>}
                      <div className="flex-1" />
                      <Button variant="primary" icon={ArrowRight} disabled={!chosen.execution_eligibility.eligible || !!v?.stale || !mutationsAllowed} onClick={() => { setSelectedStrategyId(chosen.strategy_id); nav('/remediation') }}>Review remediation</Button>
                    </div>
                  </>
                )}
              </>
            )}
          </>
        )}
      </WorkspaceGate>
    </div>
  )
}
