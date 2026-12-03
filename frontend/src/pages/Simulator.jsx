import { ArrowRight, FlaskConical, Radar } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api } from '../api/client'
import CloudGraph from '../components/CloudGraph'
import IncidentPicker from '../components/IncidentPicker'
import StrategyTable from '../components/StrategyTable'
import { Button, Card, ChangeList, EmptyState, ErrorBox, IncidentStatus, Loading, PageHeader, Pill, pct } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useApi } from '../hooks/usePolling'

// Mirrors the backend incident state machine: actions are only offered where they are allowed.
const CAN_ANALYZE = ['DETECTED', 'ANALYZED', 'SIMULATED', 'APPROVED', 'PARTIALLY_CONTAINED', 'FAILED', 'ROLLED_BACK']
const CAN_SIMULATE = ['ANALYZED', 'SIMULATED', 'APPROVED', 'PARTIALLY_CONTAINED', 'FAILED', 'ROLLED_BACK']
const tooltipStyle = { background: '#111827', border: '1px solid #263244', borderRadius: 8, fontSize: 12, color: '#F1F5F9' }

export default function Simulator() {
  const { selectedIncident, selectedStrategy, setSelectedStrategy, tick, bump, notify } = useApp()
  const nav = useNavigate()
  const inc = useApi(() => (selectedIncident ? api.incident(selectedIncident) : Promise.resolve(null)), [selectedIncident, tick])
  const strat = useApi(() => (selectedIncident ? api.strategies(selectedIncident).catch((e) => (e.status === 404 ? null : Promise.reject(e))) : Promise.resolve(null)), [selectedIncident, tick])
  const [busy, setBusy] = useState(null)
  const sim = strat.data

  useEffect(() => {
    if (sim && !sim.strategies.some((s) => s.result.strategy_id === selectedStrategy)) setSelectedStrategy(sim.recommendation.strategy_id)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sim])

  const run = async (kind) => {
    setBusy(kind)
    try {
      if (kind === 'analyze') await api.analyze(selectedIncident)
      else { const r = await api.simulate(selectedIncident); setSelectedStrategy(r.recommendation.strategy_id) }
      notify(kind === 'analyze' ? 'Attack paths recomputed from current environment' : 'Strategies simulated on independent copies', 'success')
      bump()
    } catch (e) { notify(e.message, 'error') } finally { setBusy(null) }
  }

  const analysis = inc.data?.analysis?.attack
  const chosen = sim?.strategies.find((s) => s.result.strategy_id === selectedStrategy)
  const chart = (sim?.strategies || []).filter((s) => s.applicable && s.risk_reduction !== null).map((s) => ({
    name: s.result.title.replace(/\(.*\)/, '').trim(), risk: Math.round(s.risk_reduction * 100), disruption: Math.round(s.disruption * 100)}))

  return (
    <div className="space-y-4">
      <PageHeader title="Containment Simulator" description="Counterfactual evaluation: each strategy is applied to an independent copy of the environment, the twin is rebuilt and reachability and legitimate dependencies are recomputed. Nothing here changes the lab.">
        <IncidentPicker />
      </PageHeader>
      {!selectedIncident ? <Card><EmptyState icon={Radar} title="Select an incident">Incidents are created on the Threat Intelligence page.</EmptyState></Card> : (<>
        <ErrorBox error={inc.error || strat.error} />
        <div className="grid lg:grid-cols-3 gap-4">
          <Card title="Current blast radius" className="lg:col-span-2"
            actions={<>
              <Button onClick={() => run('analyze')} loading={busy === 'analyze'} disabled={!CAN_ANALYZE.includes(inc.data?.status)}
                title={CAN_ANALYZE.includes(inc.data?.status) ? '' : `Not available for ${inc.data?.status} incidents`}>{analysis ? 'Re-analyze' : 'Analyze'}</Button>
              <Button variant="primary" icon={FlaskConical} onClick={() => run('simulate')} loading={busy === 'simulate'}
                disabled={!analysis || !CAN_SIMULATE.includes(inc.data?.status)}>Simulate strategies</Button>
            </>}>
            {inc.data && <div className="flex flex-wrap gap-2 mb-3 text-xs"><IncidentStatus status={inc.data.status} /><Pill>#{inc.data.id} {inc.data.title}</Pill></div>}
            {!analysis ? <p className="text-sm text-muted">Not analyzed yet – click Analyze to compute attack paths from the current environment.</p> : (
              <div className="grid md:grid-cols-2 gap-4 text-sm">
                <div>
                  <h4 className="text-xs uppercase text-muted mb-1">Starting identities</h4>
                  <ul className="text-xs space-y-1">{analysis.start_nodes.map((s) => <li key={s.id}><b>{s.label || s.id}</b> <span className={s.usable ? 'text-bad' : 'text-muted'}>({s.reason})</span></li>)}</ul>
                  <h4 className="text-xs uppercase text-muted mt-3 mb-1">Reachable critical assets</h4>
                  <div className="text-2xl font-semibold text-bad">{analysis.reachable_critical.length}</div>
                  <div className="text-xs">{analysis.reachable_critical.map((a) => <span key={a} className="mr-2">{a} <span className="text-muted">({analysis.critical_evidence[a]})</span></span>)}</div>
                  {analysis.unknown_critical.length > 0 && <p className="text-xs text-warn mt-1">Unknown authorization: {analysis.unknown_critical.join(', ')}</p>}
                </div>
                <div>
                  <h4 className="text-xs uppercase text-muted mb-1">Potential attack paths</h4>
                  <ul className="text-xs space-y-1.5">{analysis.paths.map((p, i) => <li key={i}>{p.labels.join(' → ')} <span className="text-muted">· {p.evidence}</span></li>)}</ul>
                  <p className="text-[11px] text-muted mt-2">{analysis.note}</p>
                  {inc.data?.analysis?.oracle && (
                    <div className="mt-2 text-[11px]">
                      <span className="text-muted">Independent check (AWS IAM policy simulator): </span>
                      {inc.data.analysis.oracle.available
                        ? (inc.data.analysis.oracle.agreement == null ? 'no checkable hops'
                          : <span className={inc.data.analysis.oracle.agreement === 1 ? 'text-ok' : 'text-bad'}>{Math.round(inc.data.analysis.oracle.agreement * 100)}% agreement on {inc.data.analysis.oracle.results.length} permission(s)</span>)
                        : <span className="text-muted">{inc.data.analysis.oracle.reason}</span>}
                    </div>
                  )}
                </div>
              </div>
            )}
          </Card>
          <Card title="Scoring model">
            <ul className="text-xs text-muted space-y-1.5">
              <li><b className="text-fg">R</b> = (A0 − A1) / A0 – share of modelled critical assets no longer reachable</li>
              <li><b className="text-fg">D</b> = Σ weights of broken services / Σ all weights (Document 8, Reporting 2)</li>
              <li><b className="text-fg">S</b> = 0.7·(1 − R) + 0.3·D – lower is better</li>
              <li>Unsafe, inapplicable or unknown-outcome strategies are never recommended as fully effective; ties prefer fewer modifications and restoration of approved least privilege.</li>
            </ul>
          </Card>
        </div>

        {strat.loading && !sim ? <Loading /> : !sim ? <Card><EmptyState icon={FlaskConical} title="No simulation yet">Analyze, then simulate strategies.</EmptyState></Card> : (<>
          {sim.stale && ['SIMULATED', 'APPROVED'].includes(inc.data?.status) && (
            <div className="rounded-lg border border-warn/50 bg-warn/10 p-3 text-sm text-amber-200">
              The lab configuration changed after this simulation (revision {sim.environment_revision} → {sim.current_revision}). Approval would be rejected as stale – click <b>Re-analyze</b>, then <b>Simulate strategies</b>.
            </div>
          )}
          {sim.stale && !['SIMULATED', 'APPROVED'].includes(inc.data?.status) && (
            <p className="text-xs text-muted">Historical simulation: the lab has changed since (e.g. remediation or reset), so these results describe the configuration at simulation time.</p>
          )}
          <Card title="Strategy comparison" subtitle={`Simulated against environment revision ${sim.environment_revision} at ${new Date(sim.created_at).toLocaleTimeString()} · click a row to review`}>
            <StrategyTable strategies={sim.strategies} selected={selectedStrategy} onSelect={setSelectedStrategy} />
            <div className={`mt-3 rounded-lg border p-3 text-sm ${sim.recommendation.kind === 'complete' ? 'border-ok/40 bg-ok/5' : 'border-warn/40 bg-warn/5'}`}>
              <b>Recommendation ({sim.recommendation.kind}):</b> {sim.recommendation.explanation}
            </div>
          </Card>
          <div className="grid lg:grid-cols-2 gap-4">
            <Card title="Risk reduction vs disruption" subtitle="Applicable strategies, percent (same 0–100 scale)">
              <div className="h-64">
                <ResponsiveContainer>
                  <BarChart data={chart} barGap={2} margin={{ bottom: 30 }}>
                    <CartesianGrid stroke="#1E293B" vertical={false} />
                    <XAxis dataKey="name" stroke="#94A3B8" fontSize={10} interval={0} angle={-15} textAnchor="end" tickLine={false} />
                    <YAxis stroke="#94A3B8" fontSize={11} domain={[0, 100]} unit="%" tickLine={false} axisLine={false} />
                    <Tooltip contentStyle={tooltipStyle} cursor={{ fill: '#1E293B' }} formatter={(v) => `${v}%`} />
                    <Legend wrapperStyle={{ fontSize: 12 }} verticalAlign="top" />
                    <Bar dataKey="risk" name="Risk reduction" fill="#3987e5" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="disruption" name="Business disruption" fill="#d95926" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Card>
            {chosen && (
              <Card title={`Selected: ${chosen.result.title}`} subtitle={chosen.result.explanation}
                actions={chosen.applicable && !chosen.result.simulation_only && ['SIMULATED', 'APPROVED'].includes(inc.data?.status) && !sim.stale && <Button variant="primary" icon={ArrowRight} onClick={() => nav('/remediation')}>Review for approval</Button>}>
                <div className="grid grid-cols-3 gap-2 text-center mb-3">
                  <div className="rounded-lg bg-side p-2"><div className="text-xs text-muted">Risk reduction</div><div className="text-lg font-semibold">{pct(chosen.risk_reduction)}</div></div>
                  <div className="rounded-lg bg-side p-2"><div className="text-xs text-muted">Disruption</div><div className="text-lg font-semibold">{chosen.applicable ? pct(chosen.disruption) : 'n/a'}</div></div>
                  <div className="rounded-lg bg-side p-2"><div className="text-xs text-muted">Residual critical</div><div className="text-lg font-semibold">{chosen.result.critical_after?.length ?? 'n/a'}</div></div>
                </div>
                {!chosen.applicable ? <p className="text-sm text-muted">Not applicable: {chosen.result.inapplicable_reason}</p> : (<>
                  <div className="text-xs space-y-1 mb-3">
                    <div><span className="text-muted">Predicted broken services: </span>{chosen.result.services_affected?.join(', ') || 'none'}</div>
                    <div><span className="text-muted">Predicted preserved services: </span>{chosen.result.services_preserved?.join(', ') || 'none'}</div>
                    {chosen.result.observed_usage && (
                      <div><span className="text-muted">Observed legitimate usage: </span>
                        {chosen.result.observed_usage.checked === 0 ? 'no history yet'
                          : chosen.result.observed_usage.broken.length
                            ? <span className="text-warn">{chosen.result.observed_usage.broken.length} of {chosen.result.observed_usage.checked} distinct operation(s) would be denied – {chosen.result.observed_usage.broken.join('; ')}</span>
                            : <span className="text-ok">all {chosen.result.observed_usage.checked} observed operation(s) still allowed</span>}
                      </div>
                    )}
                    <div><span className="text-muted">Residual paths: </span>{chosen.result.residual_paths?.map((p) => p.join(' → ')).join('; ') || 'none'}</div>
                    {chosen.result.safety_warnings?.map((w, i) => <div key={i} className="text-warn">⚠ {w}</div>)}
                  </div>
                  <h4 className="text-xs uppercase text-muted mb-1">Planned changes</h4>
                  <ChangeList changes={chosen.result.planned_changes} />
                </>)}
              </Card>
            )}
          </div>
          {chosen?.result?.predicted_graph && inc.data?.analysis?.attack_graph && (
            <div className="grid lg:grid-cols-2 gap-4">
              <Card title="Before containment" subtitle="Attack graph at analysis time"><CloudGraph graph={inc.data.analysis.attack_graph} hiddenTypes={['APPLICATION_SERVICE']} height={360} /></Card>
              <Card title="Predicted after containment" subtitle={chosen.result.title}><CloudGraph graph={chosen.result.predicted_graph} hiddenTypes={['APPLICATION_SERVICE']} height={360} /></Card>
            </div>
          )}
          <p className="text-xs text-muted">Execution is not possible from the simulator; approval and execution happen on the Remediation page.</p>
        </>)}
      </>)}
    </div>
  )
}
