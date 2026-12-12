import { ArrowRight, Crosshair } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api } from '../api/client'
import CloudGraph from '../components/graph/CloudGraph'
import { TYPE_LABEL, displayName } from '../components/graph/graphStyles'
import { scenarioNumber, shortTitle } from '../components/scenarios/meta'
import { isAutomatedWorkspace, WorkspaceGate, useScenario, useScopedAction } from '../components/scenarios/workspace'
import { Button, EmptyState, ErrorState, Mono, MetricStrip, SectionTitle, Skeleton, StatusDot, Tag, cx, fmtTime } from '../components/ui'
import { useScenarioGraph } from '../hooks/useScenarioGraph'
import { pathElementIds } from './CloudTwin'

const ANALYZABLE = new Set(['DETECTED', 'ANALYZED', 'SIMULATED', 'APPROVED', 'PARTIALLY_CONTAINED', 'FAILED', 'ROLLED_BACK'])

// The relationship sequence of one path, verbatim from the backend hops.
function Reasoning({ path, graph }) {
  const label = (id) => displayName(graph?.nodes.find((n) => n.data.id === id)?.data.label || id)
  const type = (id) => TYPE_LABEL[graph?.nodes.find((n) => n.data.id === id)?.data.type]
  return (
    <ol className="text-xs" aria-label="Permission reasoning">
      <li className="flex items-baseline gap-2"><span className="font-medium text-fg">{label(path.nodes[0])}</span><span className="t-meta">{type(path.nodes[0])} · start</span></li>
      {path.hops.map((h, i) => (
        <li key={i} style={{ paddingLeft: (i + 1) * 14 }} className="mt-1.5">
          <div className="flex flex-wrap items-baseline gap-2 text-muted"><span aria-hidden>└─</span>{h.edge_types.map((t) => <Tag key={t} mono>{t}</Tag>)}
            {h.actions.length > 0 && <span className="mono">{h.actions.join(', ')}</span>}</div>
          {h.statements.length > 0 && <div className="pl-6 mt-0.5 space-y-0.5">{h.statements.map((s) => <div key={s}><Mono copy>{s}</Mono></div>)}</div>}
          <div className="flex items-baseline gap-2 pl-6 mt-1"><span className="font-medium text-fg">{label(h.to)}</span><span className="t-meta">{type(h.to)}</span></div>
        </li>
      ))}
    </ol>
  )
}

export default function Analysis() {
  const { scenario, scenarioId, workspace, runId, mutationsAllowed, status, workflow } = useScenario()
  const automated = isAutomatedWorkspace(status, workflow, scenarioId, runId)
  const action = useScopedAction()
  const nav = useNavigate()
  const [pathIdx, setPathIdx] = useState(0)
  useEffect(() => setPathIdx(0), [scenarioId, runId])
  const g = useScenarioGraph(scenarioId, runId, 'attack', { enabled: !!workspace?.run })
  // Paths and metrics from the displayed attack snapshot (same source as the graph).
  // Snapshots captured before analysis was stored with them fall back to the run's recorded analysis (labelled).
  const legacyAnalysis = !g.data?.analysis && !!workspace?.analysis?.attack
  const a = g.data?.analysis || (g.data ? workspace?.analysis?.attack : null) || null
  const paths = a?.paths || []
  const path = paths[pathIdx]
  const highlight = useMemo(() => (path ? pathElementIds(path) : null), [path])
  const graph = g.data?.available ? g.data.graph : null
  const canAnalyze = mutationsAllowed && ANALYZABLE.has(workspace?.status)
  const run = async () => {
    const r = await action.run('analyze', () => api.analyze(scenarioId, runId), () => ({ kind: 'success', message: 'Attack-path analysis complete' }))
    if (r) g.reload(true)
  }
  const oracle = workspace?.analysis?.oracle
  const exposure = useMemo(() => {
    if (!a) return []
    const rows = [...a.reachable_critical.map((r) => ({ id: r, state: a.critical_evidence[r] })), ...a.unknown_critical.map((r) => ({ id: r, state: 'unknown' }))]
    return rows.map((r) => {
      const node = graph?.nodes.find((n) => n.data.id === r.id)?.data
      const ps = paths.filter((p) => p.target === r.id)
      return { ...r, label: node?.label || r.id, type: node?.type, criticality: node?.criticality, count: ps.length, starts: [...new Set(ps.map((p) => p.labels[0]))] }
    })
  }, [a, graph, paths])
  return (
    <div>
      <div className="flex flex-wrap items-end justify-between gap-3 mb-5">
        <div className="min-w-0">
          <div className="t-meta mb-1">Scenario {scenarioNumber(scenario)} · {shortTitle(scenario)}</div>
          <h1 className="t-title">Attack Analysis</h1>
          <p className="text-fg2 mt-1">How the affected identity and its sessions can reach sensitive resources.</p>
        </div>
        <div className="flex gap-2">
          {!automated && <Button icon={Crosshair} loading={action.busy === 'analyze'} disabled={!canAnalyze} title={mutationsAllowed ? undefined : 'Historical run: read-only'} onClick={run} variant={workspace?.analysis ? 'secondary' : 'primary'}>{workspace?.analysis ? 'Re-analyze' : 'Run analysis'}</Button>}
          <Button variant={a ? 'primary' : 'secondary'} icon={ArrowRight} disabled={!a} onClick={() => nav('/simulator')}>Compare containment strategies</Button>
        </div>
      </div>
      <WorkspaceGate what="the analysis">
        {!a && g.loading ? <Skeleton className="h-40" /> : !a ? (
          <EmptyState title="Analysis has not been run">{automated ? 'Analysis will appear as the workflow progresses.' : workspace?.incident ? 'Compute attack paths from the affected identity and any known role sessions.' : 'Waiting for detection evidence for this run.'}</EmptyState>
        ) : (
          <>
            {legacyAnalysis && <p className="t-meta mb-2">This snapshot predates stored snapshot analysis; figures come from the run's recorded analysis.</p>}
            <MetricStrip className="mb-6" items={[
              { label: 'Reachable identities', value: a.reachable_identities.length },
              { label: 'Reachable resources', value: a.summary.resources_reachable },
              { label: 'Critical assets exposed', value: a.reachable_critical.length, tone: a.reachable_critical.length ? 'bad' : undefined },
              { label: 'Attack paths', value: a.summary.paths },
              { label: 'Unknown authorization', value: a.unknown_critical.length, tone: a.unknown_critical.length ? 'warn' : undefined },
            ]} />
            <div className="grid xl:grid-cols-[minmax(0,320px)_minmax(0,1fr)] gap-4 mb-8">
              <section aria-labelledby="paths-title" className="min-w-0">
                <SectionTitle meta={`${paths.length}`}><span id="paths-title">Attack paths</span></SectionTitle>
                <ul className="border border-line rounded-lg divide-y divide-line-subtle bg-panel overflow-hidden">
                  {paths.map((p, i) => (
                    <li key={i}><button type="button" onClick={() => setPathIdx(i)} aria-pressed={pathIdx === i}
                      className={cx('w-full text-left px-3 py-2.5 text-xs transition-colors transition-std', pathIdx === i ? 'bg-selected' : 'hover:bg-hover')}>
                      <div className="flex items-center justify-between gap-2"><span className="font-medium text-fg truncate">{displayName(p.labels[0])} → {displayName(p.labels[p.labels.length - 1])}</span>
                        <span className="t-meta num shrink-0">{p.nodes.length - 1} hop{p.nodes.length > 2 ? 's' : ''}</span></div>
                      <div className="mt-0.5 flex items-center gap-2"><StatusDot tone={p.status === 'allow' ? 'bad' : 'warn'}>{p.status === 'allow' ? 'Authorized' : 'Uncertain'}</StatusDot>
                        <span className="t-meta">{p.evidence === 'observed' ? 'observed access' : 'modelled reachability'}</span></div>
                    </button></li>
                  ))}
                  {!paths.length && <li className="p-3 text-xs text-muted">No critical asset is reachable.</li>}
                </ul>
                <div className="t-meta mt-3">Start nodes</div>
                <ul className="text-xs mt-1 space-y-1">{a.start_nodes.map((s) => (
                  <li key={s.id} className="flex items-baseline gap-2"><StatusDot tone={s.usable ? 'bad' : 'off'}>{s.usable ? 'Usable' : 'Unusable'}</StatusDot><span className="text-fg2 truncate">{displayName(s.label || s.id)}</span><span className="t-meta truncate">{s.reason}</span></li>))}</ul>
              </section>
              <section aria-label="Focused path" className="min-w-0 grid lg:grid-cols-[minmax(0,1fr)_minmax(0,300px)] gap-4">
                {g.loading && !g.data ? <Skeleton className="h-[440px] rounded-lg" /> : graph ? (
                  <CloudGraph key={`${scenarioId}|${runId}`} graph={graph} highlight={highlight} focusKey={pathIdx == null ? null : `p${pathIdx}`} height={440} label="Focused attack path graph" />
                ) : <EmptyState title="Attack snapshot unavailable">{g.data?.reason}</EmptyState>}
                <div className="min-w-0">
                  <div className="t-label mb-2">Permission reasoning</div>
                  {path ? <Reasoning path={path} graph={graph} /> : <p className="text-xs text-muted">Select a path.</p>}
                  {path && <p className="t-meta mt-3">{path.evidence === 'observed' ? 'The target was accessed in the evidence.' : 'Modelled reachability — not proof that data was accessed.'}</p>}
                </div>
              </section>
            </div>
            <section aria-labelledby="exp-title" className="mb-8">
              <SectionTitle><span id="exp-title">Critical resource exposure</span></SectionTitle>
              <div className="overflow-x-auto"><table className="w-full text-xs">
                <thead className="text-muted border-b border-line text-left"><tr>{['Resource', 'Type', 'Exposure', 'Paths', 'Reached from', 'Criticality'].map((h) => <th key={h} scope="col" className="py-2 pr-4 font-medium">{h}</th>)}</tr></thead>
                <tbody>{exposure.map((r) => (
                  <tr key={r.id} className="border-b border-line-subtle">
                    <td className="py-2 pr-4 mono text-fg">{r.label}</td><td className="py-2 pr-4 text-muted">{TYPE_LABEL[r.type] || '—'}</td>
                    <td className="py-2 pr-4">{r.state === 'observed' ? <StatusDot tone="bad">Accessed in evidence</StatusDot> : r.state === 'unknown' ? <StatusDot tone="warn">Unknown</StatusDot> : <StatusDot tone="warn">Reachable (modelled)</StatusDot>}</td>
                    <td className="py-2 pr-4 num">{r.count}</td><td className="py-2 pr-4 mono text-fg2">{r.starts.map(displayName).join(', ') || '—'}</td><td className="py-2 pr-4 num">{r.criticality ?? '—'}</td>
                  </tr>))}
                  {!exposure.length && <tr><td colSpan={6} className="py-3 text-muted">No critical exposure.</td></tr>}
                </tbody>
              </table></div>
            </section>
            <section aria-labelledby="iam-title">
              <SectionTitle meta={oracle?.scope}><span id="iam-title">IAM policy simulator checks</span></SectionTitle>
              {!oracle ? <p className="text-xs text-muted">No checks recorded.</p> : !oracle.available ? <p className="text-xs text-muted">Not available — {oracle.reason}</p> : (
                <div className="overflow-x-auto"><table className="w-full text-xs">
                  <thead className="text-muted border-b border-line text-left"><tr>{['Principal', 'Action', 'Resource', 'AegisTwin', 'AWS', 'Agreement'].map((h) => <th key={h} scope="col" className="py-2 pr-4 font-medium">{h}</th>)}</tr></thead>
                  <tbody>{(oracle.results || []).map((r, i) => (
                    <tr key={i} className="border-b border-line-subtle"><td className="py-1.5 pr-4 mono">{r.principal}</td><td className="pr-4 mono">{r.action}</td><td className="pr-4 mono text-muted max-w-[280px] truncate">{r.resource_arn}</td>
                      <td className="pr-4">{r.aegis}</td><td className="pr-4">{r.aws}{r.allowed_by_org === false ? ' · SCP deny' : ''}</td>
                      <td className="pr-4">{r.agree === false ? <StatusDot tone="bad">Disagrees</StatusDot> : r.agree ? <StatusDot tone="ok">Agrees</StatusDot> : '—'}</td></tr>))}</tbody>
                </table></div>
              )}
              <p className="t-meta mt-2">{workspace.analysis ? `Analyzed ${fmtTime(workspace.analysis.analyzed_at)}` : 'Detection-time snapshot (analysis not run yet)'} · attack snapshot #{g.data?.snapshot_id} · revision <span className="mono">{g.data?.environment_revision}</span></p>
            </section>
          </>
        )}
      </WorkspaceGate>
      <ErrorState error={g.error} title="Graph request failed" />
    </div>
  )
}
