import { Link2, Unlink } from 'lucide-react'
import { useMemo, useState } from 'react'
import { canonicalPositions } from './graphLayout'
import { SegmentedControl, Tag, cx } from '../ui'
import CloudGraph, { DEFAULT_VIEW } from './CloudGraph'

// Two or three canvases built from separate snapshot payloads, with optional synchronised viewport, selection and filters.
// Below the md breakpoint a segmented control shows one canvas at a time instead of tiny side-by-side graphs.
export default function GraphComparison({ panels, diff, onSelect, selection, height = 440, highlight, actions, layoutGraphs, layoutKey }) {
  // One canonical layout for every canvas (union of all compared snapshots), stable across strategy switches.
  const lk = layoutKey ?? panels.map((p) => p.side).join('|')
  const positions = useMemo(() => canonicalPositions(layoutGraphs || panels.map((p) => p.graph)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [lk, (layoutGraphs || []).length, panels.map((p) => (p.graph ? 1 : 0)).join('')])
  const [viewport, setViewport] = useState(null)
  const [sync, setSync] = useState(true)
  const [viewState, setViewState] = useState(DEFAULT_VIEW)
  const [mobileSide, setMobileSide] = useState(panels[panels.length - 1].side)
  const c = diff?.counts
  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center gap-2">
        {c && <div className="flex flex-wrap items-center gap-1.5 text-xs" aria-label="Diff counts">
          <Tag><span className="num">{c.edges_before} → {c.edges_after}</span>&nbsp;edges</Tag>
          <Tag className="text-ok">−<span className="num">{c.removed_edges}</span>&nbsp;removed</Tag>
          <Tag className={c.added_edges ? 'text-warn' : ''}>+<span className="num">{c.added_edges}</span>&nbsp;added</Tag>
          <Tag><span className="num">{c.changed_nodes}</span>&nbsp;nodes changed</Tag>
        </div>}
        <div className="flex-1" />
        {actions}
        <button type="button" onClick={() => setSync(!sync)} aria-pressed={sync} className="inline-flex items-center gap-1.5 h-7 px-2 rounded-md text-xs text-fg2 hover:bg-hover">
          {sync ? <Link2 size={13} /> : <Unlink size={13} />}{sync ? 'Synced' : 'Independent'}
        </button>
      </div>
      <div className="md:hidden"><SegmentedControl label="Graph" value={mobileSide} onChange={setMobileSide} options={panels.map((p) => ({ value: p.side, label: p.label }))} /></div>
      <div className={cx('grid gap-3', panels.length === 3 ? 'md:grid-cols-2 2xl:grid-cols-3' : 'md:grid-cols-2')}>
        {panels.map(({ graph, label, side, note, kind }) => (
          <div key={side} className={cx('min-w-0', mobileSide !== side && 'hidden md:block')}>
            <div className="flex items-center gap-2 mb-1.5 text-xs"><span className="font-medium text-fg">{label}</span>{kind && <span className="t-meta">{kind}</span>}</div>
            {graph ? (
              <CloudGraph graph={graph} height={height} label={`${label} graph`} highlight={highlight} positions={positions} layoutKey={lk}
                viewport={sync ? viewport : undefined} onViewport={sync ? setViewport : undefined}
                viewState={sync ? viewState : undefined} onViewStateChange={sync ? setViewState : undefined}
                selectedId={selection?.id} onSelect={(s) => onSelect?.(s ? { ...s, side } : null)} />
            ) : (
              <div className="graph-background rounded-lg border border-dashed border-line flex items-center justify-center p-6 text-xs text-muted text-center" style={{ height }}>
                {note || 'Not available.'}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}
