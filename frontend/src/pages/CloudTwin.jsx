import { PanelLeftClose, PanelLeftOpen, PanelRightClose, PanelRightOpen } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import CloudGraph from '../components/graph/CloudGraph'
import GraphInspector from '../components/graph/GraphInspector'
import GraphLegend from '../components/graph/GraphLegend'
import { LAYER_NAMES, layerOf } from '../components/graph/graphLayout'
import { TYPE_LABEL, displayName } from '../components/graph/graphStyles'
import { scenarioNumber, shortTitle } from '../components/scenarios/meta'
import { STAGE_KIND, STAGE_LABELS, WorkspaceBanner, useScenario } from '../components/scenarios/workspace'
import { EmptyState, ErrorState, IconButton, Notice, SegmentedControl, Skeleton, StatusDot, Tabs, cx, fmtTime } from '../components/ui'
import { useMediaQuery } from '../hooks/useMediaQuery'
import { useScenarioGraph } from '../hooks/useScenarioGraph'

const STAGES = ['baseline', 'attack', 'predicted', 'actual', 'rolled_back', 'reset']
const POST_REMEDIATION = new Set(['REMEDIATED', 'VERIFIED', 'PARTIALLY_CONTAINED', 'FAILED'])

export function defaultStage(workspace) {
  const st = workspace?.active ? workspace?.status : workspace?.last_completed_status || workspace?.status
  if (!workspace?.run) return 'baseline'
  // After a Lab Reset the run's latest state is the verified baseline captured at reset (not the old attack graph).
  if (!workspace.active && workspace.run?.status === 'RESET') return workspace.available_stages?.includes('reset') ? 'reset' : 'baseline'
  if (st === 'ROLLED_BACK') return 'rolled_back'
  if (POST_REMEDIATION.has(st)) return workspace.available_stages?.includes('actual') ? 'actual' : 'attack'
  if (st === 'SETTING_UP' || st === 'WAITING_FOR_EVIDENCE') {
    return workspace.available_stages?.includes('attack') ? 'attack' : 'baseline'
  }
  return 'attack'
}

export function pathElementIds(path) {
  const ids = [...path.nodes]
  for (const hop of path.hops || []) for (const t of hop.edge_types || []) ids.push(`${hop.from}|${t}|${hop.to}`)
  return ids
}

function ResourcesPanel({ graph, selection, onSelect, paths, pathIdx, onPath }) {
  const [tab, setTab] = useState(paths.length ? 'paths' : 'resources')
  const groups = useMemo(() => {
    const g = {}
    for (const n of graph?.nodes || []) (g[layerOf(n.data.type)] ||= []).push(n.data)
    return Object.entries(g).sort(([a], [b]) => a - b)
  }, [graph])
  return (
    <div className="h-full flex flex-col min-h-0">
      <Tabs label="Side panel" value={tab} onChange={setTab} className="px-3 shrink-0"
        tabs={[{ value: 'paths', label: 'Paths', count: paths.length }, { value: 'resources', label: 'Resources', count: graph?.nodes.length ?? 0 }]} />
      <div className="flex-1 overflow-y-auto p-2 min-h-0">
        {tab === 'paths' ? (
          !paths.length ? <p className="text-xs text-muted p-2">No computed attack paths for this snapshot.</p> : (
            <ul className="space-y-1">{paths.map((p, i) => (
              <li key={i}><button type="button" onClick={() => onPath(pathIdx === i ? null : i)} aria-pressed={pathIdx === i}
                className={cx('w-full text-left rounded-md px-2.5 py-2 text-xs border transition-colors transition-std', pathIdx === i ? 'border-accent-border bg-accent-muted' : 'border-transparent hover:bg-hover')}>
                <div className="flex items-center gap-1.5 mb-0.5"><StatusDot tone={p.status === 'allow' ? 'bad' : 'warn'}>{p.status === 'allow' ? 'Reachable' : 'Uncertain'}</StatusDot><span className="t-meta">· {p.nodes.length - 1} hops · {p.evidence}</span></div>
                <div className="text-fg2 leading-snug">{p.labels.map(displayName).join(' → ')}</div>
              </button></li>))}
            </ul>
          )
        ) : groups.map(([layer, nodes]) => (
          <div key={layer} className="mb-2">
            <div className="t-label px-2 py-1">{LAYER_NAMES[layer] || 'Other'}</div>
            {nodes.map((n) => (
              <button key={n.id} type="button" onClick={() => onSelect({ group: 'nodes', id: n.id })}
                className={cx('w-full flex items-center gap-2 h-7 px-2 rounded-md text-xs text-left', selection?.id === n.id ? 'bg-selected text-fg' : 'text-fg2 hover:bg-hover')}>
                <span className={cx('w-1.5 h-1.5 rounded-full shrink-0', n.compromised || n.exposed ? 'bg-bad' : n.status === 'unavailable' ? 'bg-bad' : 'bg-disabled')} aria-hidden />
                <span className="truncate flex-1">{displayName(n.label)}</span><span className="t-meta shrink-0">{TYPE_LABEL[n.type]?.split(' ')[0]}</span>
              </button>
            ))}
          </div>
        ))}
      </div>
    </div>
  )
}

export default function CloudTwin() {
  const { scenario, scenarioId, workspace, runId, simulationId, selectedStrategyId } = useScenario()
  const [stage, setStage] = useState(null)
  const [selection, setSelection] = useState(null)
  const [pathIdx, setPathIdx] = useState(null)
  const wide = useMediaQuery('(min-width: 1536px)')
  const [leftPref, setLeft] = useState(null)
  const [rightPref, setRight] = useState(null)
  const left = leftPref ?? wide
  const right = rightPref ?? wide
  useEffect(() => { setStage(null); setSelection(null); setPathIdx(null) }, [scenarioId, runId])
  const shown = stage || defaultStage(workspace)
  useEffect(() => { setSelection(null); setPathIdx(null); setFocusNode(null) }, [shown, scenarioId, runId])
  const g = useScenarioGraph(scenarioId, runId, shown, { simulationId, strategyId: shown === 'predicted' ? selectedStrategyId : undefined, interval: 8000 })
  const data = g.data
  const display = data?.available ? data.overlay || data.graph : null
  // Paths, exposure and inspector data all come from the displayed snapshot (never from current analysis).
  const paths = data?.analysis?.paths || (data?.available && !data?.analysis && shown === 'attack' ? workspace?.analysis?.attack?.paths || [] : [])
  const effective = data?.available ? data.graph : null
  const highlight = useMemo(() => (pathIdx != null && paths[pathIdx] ? pathElementIds(paths[pathIdx]) : null), [pathIdx, paths])
  const available = workspace?.available_stages || ['baseline', 'attack']
  const services = (display?.nodes || []).filter((n) => n.data.type === 'APPLICATION_SERVICE').map((n) => n.data)
  const exposed = (effective?.nodes || []).filter((n) => n.data.exposed).length
  const onPathEdges = (effective?.edges || []).filter((e) => e.data.on_path).length
  const [focusNode, setFocusNode] = useState(null)
  const select = (s) => { setSelection(s); if (!s) setFocusNode(null) }
  const pinned = right && wide
  const overlay = !wide && !!selection
  const onContext = (action, id) => {
    if (action === 'inspect') select({ group: 'nodes', id })
    else if (action === 'paths') { const i = paths.findIndex((p) => p.nodes.includes(id)); setPathIdx(i >= 0 ? i : null); setLeft(true) }
    else if (action === 'clear') { setPathIdx(null); setSelection(null) }
  }
  const graphHeight = 'max(440px, calc(100vh - 300px))'
  return (
    <div>
      <div className="flex flex-wrap items-end justify-between gap-3 mb-4">
        <div className="min-w-0">
          <div className="t-meta mb-1">Scenario {scenarioNumber(scenario)} · {shortTitle(scenario)}</div>
          <h1 className="t-title">Cloud Twin</h1>
        </div>
        <SegmentedControl label="Graph stage" value={shown} onChange={setStage}
          options={STAGES.filter((s) => s !== 'rolled_back' && s !== 'reset' || available.includes(s)).map((s) => ({ value: s, label: STAGE_LABELS[s], dim: !available.includes(s), hint: available.includes(s) ? STAGE_KIND[s] : 'Not captured for this run' }))} />
      </div>
      <WorkspaceBanner />
      <ErrorState error={g.error} title="Graph snapshot request failed" stale={g.stale} />
      {data?.preview && <Notice tone="info" title="Preview — not executed." className="mb-3">Predicted attack surface if this scenario were run.</Notice>}
      {shown === 'predicted' && data?.available && <Notice tone="info" title="Prediction." className="mb-3">Simulated outcome of the selected strategy — not verified containment.</Notice>}
      <div className="relative grid gap-3" style={{ gridTemplateColumns: `${left && wide ? 'minmax(0,236px) ' : ''}minmax(0,1fr)${pinned ? ' minmax(0,320px)' : ''}` }}>
        {left && (
          <aside aria-label="Resources and attack paths" className={cx('rounded-lg border border-line bg-panel min-h-0 overflow-hidden slide-in', !wide && 'absolute left-2 top-12 bottom-2 w-[min(260px,calc(100%-16px))] z-20 shadow-2xl')}
            style={wide ? { height: graphHeight } : undefined}>
            <ResourcesPanel graph={display} selection={selection} onSelect={select} paths={paths} pathIdx={pathIdx} onPath={setPathIdx} />
          </aside>
        )}
        <div className="min-w-0">
          {g.loading && !data ? <Skeleton style={{ height: graphHeight }} className="rounded-lg" /> : !data?.available ? (
            <div className="graph-background rounded-lg border border-dashed border-line flex items-center justify-center" style={{ height: graphHeight }}>
              <EmptyState title={`${STAGE_LABELS[shown]} snapshot unavailable`}>{data?.reason || 'No snapshot.'} No other stage is substituted.</EmptyState>
            </div>
          ) : (
            <CloudGraph key={`${scenarioId}|${runId}|${workspace?.run?.status === 'RESET' ? 'reset' : 'live'}`} graph={display} onSelect={select} selectedId={selection?.id} highlight={focusNode ? [focusNode] : highlight} focusKey={focusNode ? `n${focusNode}` : pathIdx == null ? null : `p${pathIdx}`} layoutKey={`${scenarioId}|${runId}`}
              height={graphHeight} label={`${STAGE_LABELS[shown]} graph of scenario ${scenarioNumber(scenario)}`} onContextAction={onContext}
              toolbarExtra={<>
                <IconButton icon={left ? PanelLeftClose : PanelLeftOpen} label={left ? 'Hide resources and paths' : 'Show resources and paths'} onClick={() => setLeft(!left)} />
                {wide && <IconButton icon={right ? PanelRightClose : PanelRightOpen} label={right ? 'Hide inspector' : 'Show inspector'} onClick={() => setRight(!right)} />}
              </>} />
          )}
        </div>
        {(pinned || overlay) && (
          <aside aria-label="Inspector" className={cx('rounded-lg border border-line bg-panel p-4 overflow-y-auto',
            overlay ? 'fixed right-3 bottom-3 top-28 w-[min(340px,calc(100vw-24px))] z-40 shadow-2xl slide-in' : '')} style={pinned ? { height: graphHeight } : undefined}>
            <GraphInspector graph={display} selection={selection} snapshotLabel={STAGE_LABELS[shown]} paths={paths} onSelect={select} diff={data?.diff}
              onFocus={(id) => { setPathIdx(null); setFocusNode(id) }}
              onClose={() => setSelection(null)} snapshotMeta={data?.available ? { revision: data.environment_revision, captured: data.captured_at ? fmtTime(data.captured_at) : data.derived ? 'derived' : null } : null} />
          </aside>
        )}
      </div>
      {data?.available && (
        <div className="mt-3 flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-muted border-t border-line-subtle pt-3" aria-label="Snapshot summary">
          <span><span className={cx('num', exposed ? 'text-bad' : 'text-fg2')}>{exposed}</span> critical exposed</span>
          <span><span className="num text-fg2">{onPathEdges}</span> attack relationships</span>
          {data.diff && <span>vs attack <span className="num text-fg2">{data.diff.counts.edges_before} → {data.diff.counts.edges_after}</span> edges</span>}
          {services.map((s) => <StatusDot key={s.id} tone={{ operational: 'ok', unavailable: 'bad', degraded: 'warn', stopped: 'off' }[s.status] || 'warn'}>{s.label} {s.status}</StatusDot>)}
          <span className="ml-auto">{data.preview ? 'preview (not executed)' : STAGE_KIND[shown]} · {data.counts.nodes} nodes · {data.counts.edges} edges{data.run_id ? <> · run <span className="mono">{data.run_id}</span></> : ''}{data.environment_revision ? <> · <span className="mono">{data.environment_revision}</span></> : ''}{data.snapshot_id ? ` · snapshot #${data.snapshot_id}` : ''}{data.captured_at ? ` · ${fmtTime(data.captured_at)}` : ''}</span>
        </div>
      )}
      <div className="mt-3"><GraphLegend diff={!!data?.overlay} /></div>
    </div>
  )
}
