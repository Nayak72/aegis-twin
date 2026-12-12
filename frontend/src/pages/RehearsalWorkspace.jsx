import { useEffect, useMemo, useState } from 'react'
import { api } from '../api/client'
import CloudGraph from '../components/graph/CloudGraph'
import GraphComparison from '../components/graph/GraphComparison'
import GraphInspector from '../components/graph/GraphInspector'
import { EmptyState, ErrorState, Notice, ResultBadge, SegmentedControl, SkeletonRows, fmtTime, pct } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useApi } from '../hooks/usePolling'

const TITLES = { cloud: 'Cloud Twin', intelligence: 'Threat Intelligence', analysis: 'Attack Analysis', simulation: 'Containment Simulator', remediation: 'Remediation' }

function Rows({ headers, rows }) {
  return <div className="overflow-x-auto"><table className="w-full text-xs"><thead><tr>{headers.map((h) => <th key={h} className="text-left text-muted py-2 pr-4">{h}</th>)}</tr></thead>
    <tbody>{rows.map((row, i) => <tr key={i} className="border-t border-line-subtle">{row.map((cell, j) => <td key={j} className="py-2 pr-4 align-top">{cell}</td>)}</tr>)}</tbody></table></div>
}

function Twin({ report, selected }) {
  const [stage, setStage] = useState('result')
  const [selection, setSelection] = useState(null)
  useEffect(() => { setStage('result'); setSelection(null) }, [report.rehearsal_id])
  const graph = { baseline: report.baseline.graph, configured: report.configured.graph, predicted: selected?.diff_overlay || selected?.predicted_graph, result: report.resulting_overlay || report.resulting_graph }[stage]
  const options = [
    { value: 'baseline', label: 'Baseline' }, { value: 'configured', label: 'Configured' },
    { value: 'predicted', label: 'Selected prediction' }, { value: 'result', label: 'Model result' },
  ]
  return <><div className="mb-3"><SegmentedControl label="Rehearsal graph stage" options={options} value={stage} onChange={(next) => { setStage(next); setSelection(null) }} /></div>
    <div className="grid xl:grid-cols-[minmax(0,1fr)_300px] gap-3">{graph ? <CloudGraph graph={graph} onSelect={setSelection} selectedId={selection?.id}
      layoutKey={`rehearsal-${report.rehearsal_id}`} label={`${stage} rehearsal graph`} height={500} /> : <EmptyState title="Prediction unavailable">This strategy has no modelled graph.</EmptyState>}
      <aside className="border border-line rounded-lg p-3"><GraphInspector graph={graph} selection={selection} snapshotLabel={`${stage} rehearsal`} onSelect={setSelection} /></aside></div></>
}

function Intelligence({ report }) {
  const d = report.detection
  return <><p className="text-sm mb-3">{d.classification} · {d.severity} · rules {d.rules.join(', ')}</p>
    <h2 className="t-h3 mb-2">Synthetic evidence timeline</h2>
    <Rows headers={['Time', 'Operation', 'Actor', 'Outcome', 'Source']} rows={d.timeline.map((e) => [fmtTime(e.time), `${e.service}:${e.event_name}`, e.actor, e.outcome, 'rehearsal'])} />
    <h2 className="t-h3 mt-6 mb-2">ATT&CK mappings</h2>
    <Rows headers={['Technique', 'Name', 'Basis']} rows={d.mitre.map((m) => [m.id, m.name, m.basis])} />
  </>
}

function Analysis({ report }) {
  const paths = report.analysis.paths || []
  const [index, setIndex] = useState(0)
  useEffect(() => setIndex(0), [report.rehearsal_id])
  const path = paths[index]
  const highlight = useMemo(() => {
    if (!path) return null
    return [...path.nodes, ...(path.hops || []).flatMap((h) => (h.edge_types || []).map((t) => `${h.from}|${t}|${h.to}`))]
  }, [path])
  return <><p className="text-sm mb-3">{report.analysis.reachable_critical.length} modelled critical assets reachable · {report.analysis.unknown_critical.length} unknown</p>
    <div className="grid xl:grid-cols-[300px_minmax(0,1fr)] gap-4"><section><h2 className="t-h3 mb-2">Modelled attack paths</h2>
      {paths.length ? <ul>{paths.map((p, i) => <li key={i}><button type="button" aria-pressed={i === index} className="text-left text-xs py-2 text-accent hover:underline" onClick={() => setIndex(i)}>{p.labels.join(' → ')}</button></li>)}</ul> : <p className="text-xs text-muted">No modelled critical path.</p>}
      {path && <div className="mt-3 text-xs"><h3 className="font-medium">Permission reasoning</h3>{(path.hops || []).map((h, i) => <p key={i} className="mt-1">{h.from} → {h.to} · {(h.actions || []).join(', ') || (h.edge_types || []).join(', ')}</p>)}</div>}</section>
      <CloudGraph graph={report.configured.graph} highlight={highlight} focusKey={path ? `path-${index}` : null} layoutKey={`rehearsal-${report.rehearsal_id}`} label="Modelled attack paths" height={480} /></div></>
}

function Simulation({ report, selected, select }) {
  const results = report.simulation.strategies
  return <><Rows headers={['Strategy', 'Risk reduction', 'Disruption', 'Model execution']} rows={results.map((s) => [
    <button key={s.strategy_id} type="button" disabled={!s.predicted_graph} aria-pressed={selected?.strategy_id === s.strategy_id} className="text-left text-accent hover:underline disabled:text-muted" onClick={() => select(s.strategy_id)}>{s.title}</button>,
    pct(s.risk_reduction), pct(s.disruption), s.strategy_id === report.containment.strategy_id ? 'Selected by model' : 'Not selected'])} />
    <p className="text-xs text-muted my-3">{report.simulation.recommendation.explanation}</p>
    <GraphComparison height={400} diff={selected?.graph_diff} layoutKey={`rehearsal-${report.rehearsal_id}`} panels={[
      { graph: report.configured.graph, label: 'Before', side: 'before', kind: 'simulated configuration' },
      { graph: selected?.diff_overlay || selected?.predicted_graph, label: 'Selected prediction', side: 'predicted', kind: 'simulation only' },
      { graph: report.resulting_overlay || report.resulting_graph, label: 'Executed model strategy', side: 'after', kind: 'not AWS verification' },
    ]} />
  </>
}

function Remediation({ report, selected }) {
  const v = report.verification
  return <><Notice tone="info" title="Simulated containment." className="mb-4">No IAM policy, credential or AWS resource was changed. No live security or service probe was performed.</Notice>
    <p className="text-xs mb-3">Model-selected strategy: <span className="mono">{report.containment.strategy_id}</span> · {report.containment.status}</p>
    {selected && selected.strategy_id !== report.containment.strategy_id && <p className="text-xs text-muted mb-3">The selected prediction is {selected.title}; the result below remains tied to the model-selected strategy.</p>}
    <h2 className="t-h3 mb-2">Simulated changes</h2>
    <Rows headers={['Operation', 'Target', 'Description']} rows={report.containment.changes.map((c) => [c.op, c.target, c.description])} />
    <h2 className="t-h3 mt-6 mb-2">Independent model recomputation</h2>
    <p className="text-xs mb-2">Security: <ResultBadge status={v.security_status} /> · AWS verification: not performed</p>
    <Rows headers={['Service', 'Model result', 'Reason']} rows={v.services.map((s) => [s.name, s.status, s.reason])} />
    {v.authorization_uncertainty?.length > 0 && <p className="text-xs text-warn mt-3">{v.authorization_uncertainty.join(' · ')}</p>}
  </>
}

export default function RehearsalWorkspace({ section }) {
  const { viewedWorkflow: workflow, selectedRehearsalStrategyId, setSelectedRehearsalStrategyId } = useApp()
  const id = workflow?.rehearsal_id
  const data = useApi((signal) => api.rehearsal(id, signal), ['rehearsal-workspace', id], 0, { enabled: !!id })
  const r = data.data
  const selected = r?.simulation.strategies.find((s) => s.strategy_id === (selectedRehearsalStrategyId || r.containment.strategy_id))
  return <div><h1 className="t-title mb-3">{TITLES[section]}</h1>
    <Notice tone="warn" title="AWS rehearsal — simulated." className="mb-4">Synthetic evidence and modelled outcomes only. No AWS scenario activity, containment or live verification occurred. Workflow <span className="mono">{workflow.workflow_id}</span>{id && <> · rehearsal <span className="mono">{id}</span></>}.</Notice>
    {workflow.status === 'FAILED' || workflow.status === 'INTERRUPTED' ? <ErrorState error={{ message: workflow.error || 'Rehearsal did not complete.' }} title={`Rehearsal stopped at ${workflow.stage}`} />
      : !id ? <EmptyState title="Rehearsal in progress">Current stage: {workflow.stage.replaceAll('_', ' ')}. Results will appear when available.</EmptyState>
        : data.error ? <ErrorState error={data.error} title="Rehearsal could not be loaded" /> : !r ? <SkeletonRows rows={6} />
          : section === 'cloud' ? <Twin report={r} selected={selected} /> : section === 'intelligence' ? <Intelligence report={r} />
            : section === 'analysis' ? <Analysis report={r} /> : section === 'simulation' ? <Simulation report={r} selected={selected} select={setSelectedRehearsalStrategyId} />
              : <Remediation report={r} selected={selected} />}
  </div>
}
