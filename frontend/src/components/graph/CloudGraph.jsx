import cytoscape from 'cytoscape'
import { Eye, EyeOff, LayoutTemplate, Link2, Maximize, Maximize2, Minimize, Route, Unlink, ZoomIn, ZoomOut } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { IconButton, Separator, cx } from '../ui'
import { buildStyles } from './graphStyles'
import { layeredPositions } from './graphLayout'
import { applyUpdate, filterGraph } from './graphUpdates'

const reducedMotion = () => typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches

export const DEFAULT_VIEW = { view: 'full', showDependencies: true, showBlocked: true }

// Graph toolbar: viewport, view filters and fullscreen. View state may be controlled (shared between canvases).
function Toolbar({ cyRef, viewState, setViewState, onResetLayout, fullscreen, setFullscreen, extra }) {
  const zoom = (f) => { const cy = cyRef.current; if (cy) cy.zoom({ level: cy.zoom() * f, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } }) }
  return (
    <div role="toolbar" aria-label="Graph controls" className="absolute left-2 top-2 z-10 flex items-center gap-0.5 rounded-md border border-line bg-panel/95 p-0.5 shadow-lg">
      <IconButton icon={ZoomIn} label="Zoom in" onClick={() => zoom(1.2)} />
      <IconButton icon={ZoomOut} label="Zoom out" onClick={() => zoom(1 / 1.2)} />
      <IconButton icon={Maximize2} label="Fit graph" onClick={() => cyRef.current?.animate({ fit: { padding: 28 } }, { duration: reducedMotion() ? 0 : 220 })} />
      <IconButton icon={LayoutTemplate} label="Reset layout" onClick={onResetLayout} />
      <Separator vertical className="mx-0.5 my-1" />
      <IconButton icon={Route} label={viewState.view === 'attack' ? 'Show full topology' : 'Attack paths only'} active={viewState.view === 'attack'}
        onClick={() => setViewState({ ...viewState, view: viewState.view === 'attack' ? 'full' : 'attack' })} />
      <IconButton icon={viewState.showDependencies ? Link2 : Unlink} label={viewState.showDependencies ? 'Hide legitimate dependencies' : 'Show legitimate dependencies'}
        active={viewState.showDependencies} onClick={() => setViewState({ ...viewState, showDependencies: !viewState.showDependencies })} />
      <IconButton icon={viewState.showBlocked ? Eye : EyeOff} label={viewState.showBlocked ? 'Hide blocked relationships' : 'Show blocked relationships'}
        active={viewState.showBlocked} onClick={() => setViewState({ ...viewState, showBlocked: !viewState.showBlocked })} />
      <Separator vertical className="mx-0.5 my-1" />
      <IconButton icon={fullscreen ? Minimize : Maximize} label={fullscreen ? 'Exit fullscreen' : 'Fullscreen'} onClick={() => setFullscreen(!fullscreen)} />
      {extra}
    </div>
  )
}

// One Cytoscape instance per mount; snapshots are applied incrementally; viewport and positions are kept.
// The graph is fitted on its first non-empty load and when the user asks - never on resize.
export default function CloudGraph({ graph, onSelect, selectedId, highlight, focusKey, viewport, onViewport, height = 520, label = 'Cloud security graph',
  viewState: controlledView, onViewStateChange, toolbar = true, toolbarExtra, onContextAction, className }) {
  const ref = useRef(null)
  const cyRef = useRef(null)
  const fitted = useRef(false)
  const cb = useRef({})
  const applyingViewport = useRef(false)
  const [localView, setLocalView] = useState(DEFAULT_VIEW)
  const [fullscreen, setFullscreen] = useState(false)
  const [menu, setMenu] = useState(null)
  const viewState = controlledView || localView
  const setViewState = onViewStateChange || setLocalView
  cb.current = { onSelect, onViewport, onContextAction }

  useEffect(() => {
    const cy = cytoscape({ container: ref.current, elements: [], layout: { name: 'preset' }, wheelSensitivity: 0.3, minZoom: 0.2, maxZoom: 3,
      boxSelectionEnabled: false, style: buildStyles() })
    cy.on('tap', 'node, edge', (evt) => { setMenu(null); cb.current.onSelect?.({ group: evt.target.group(), id: evt.target.id() }) })
    cy.on('tap', (evt) => { if (evt.target === cy) { setMenu(null); cb.current.onSelect?.(null) } })
    cy.on('cxttap', 'node', (evt) => {
      if (!cb.current.onContextAction) return
      const p = evt.renderedPosition
      setMenu({ id: evt.target.id(), arn: evt.target.data('arn'), x: p.x, y: p.y })
    })
    cy.on('viewport', () => {
      setMenu(null)
      if (!applyingViewport.current) cb.current.onViewport?.({ zoom: cy.zoom(), pan: { ...cy.pan() } })
    })
    cyRef.current = cy
    fitted.current = false
    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(() => cy.resize()) : null
    ro?.observe(ref.current)
    return () => { ro?.disconnect(); cy.destroy(); cyRef.current = null }
  }, [])

  const positions = useMemo(() => (graph ? layeredPositions(graph.nodes) : {}), [graph])
  const keepKey = (highlight || []).join(',')
  const filtered = useMemo(() => filterGraph(graph, { ...viewState, keep: highlight || [] }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [graph, viewState.view, viewState.showDependencies, viewState.showBlocked, keepKey])

  useEffect(() => {
    const cy = cyRef.current
    if (!cy) return
    applyUpdate(cy, filtered, positions)
    if (!fitted.current && filtered.nodes.length) { cy.fit(undefined, 28); fitted.current = true }
    if (!filtered.nodes.length) fitted.current = false
  }, [filtered, positions])

  // Path focus: highlight the exact elements, dim everything else, bring them into view.
  useEffect(() => {
    const cy = cyRef.current
    if (!cy) return
    const ids = new Set(highlight || [])
    cy.batch(() => {
      cy.elements().removeClass('hl dim')
      if (!ids.size) return
      cy.elements().forEach((el) => el.addClass(ids.has(el.id()) ? 'hl' : 'dim'))
    })
    if (ids.size && focusKey) {
      const els = cy.elements('.hl')
      if (els.length) cy.animate({ fit: { eles: els, padding: 60 } }, { duration: reducedMotion() ? 0 : 240 })
    }
  }, [keepKey, focusKey, filtered]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const cy = cyRef.current
    if (!cy) return
    cy.elements(':selected').unselect()
    if (selectedId) cy.getElementById(selectedId).select()
  }, [selectedId, filtered])

  useEffect(() => {
    const cy = cyRef.current
    if (!cy || !viewport) return
    const p = cy.pan()
    if (Math.abs(cy.zoom() - viewport.zoom) < 1e-6 && Math.abs(p.x - viewport.pan.x) < 0.5 && Math.abs(p.y - viewport.pan.y) < 0.5) return
    applyingViewport.current = true
    cy.viewport({ zoom: viewport.zoom, pan: viewport.pan })
    applyingViewport.current = false
  }, [viewport])

  useEffect(() => { const cy = cyRef.current; if (cy) setTimeout(() => cy.resize(), 0) }, [fullscreen])
  useEffect(() => {
    if (!fullscreen) return undefined
    const onKey = (e) => { if (e.key === 'Escape') setFullscreen(false) }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [fullscreen])

  const resetLayout = () => {
    const cy = cyRef.current
    if (!cy || !graph) return
    const pos = layeredPositions(graph.nodes)
    cy.nodes().forEach((n) => { if (pos[n.id()]) n.animate({ position: pos[n.id()] }, { duration: reducedMotion() ? 0 : 220 }) })
    setTimeout(() => cy.animate({ fit: { padding: 28 } }, { duration: reducedMotion() ? 0 : 200 }), reducedMotion() ? 0 : 230)
  }

  const runMenu = (action) => {
    const m = menu
    setMenu(null)
    if (!m) return
    if (action === 'copy') navigator.clipboard?.writeText(m.arn || m.id)
    else if (action === 'focus') { const cy = cyRef.current; const n = cy?.getElementById(m.id); if (n?.length) cy.animate({ center: { eles: n }, zoom: Math.max(cy.zoom(), 1.1) }, { duration: reducedMotion() ? 0 : 220 }) }
    else cb.current.onContextAction?.(action, m.id)
  }

  return (
    <div className={cx(fullscreen ? 'fixed inset-0 z-50 bg-bg p-3' : 'relative', className)}>
      <div className="relative graph-background rounded-lg border border-line-subtle overflow-hidden touch-none" style={{ height: fullscreen ? '100%' : height }}>
        <div ref={ref} style={{ width: '100%', height: '100%' }} aria-label={label} role="img" />
        {toolbar && <Toolbar cyRef={cyRef} viewState={viewState} setViewState={setViewState} onResetLayout={resetLayout}
          fullscreen={fullscreen} setFullscreen={setFullscreen} extra={toolbarExtra} />}
        {graph && !filtered.nodes.length && <div className="absolute inset-0 flex items-center justify-center text-xs text-muted pointer-events-none">Nothing to show with the current filters.</div>}
        {menu && (
          <ul role="menu" aria-label="Resource actions" className="absolute z-20 min-w-[170px] rounded-md border border-line bg-raised shadow-xl p-1 text-[13px] pop-enter" style={{ left: menu.x, top: menu.y }}
            onKeyDown={(e) => e.key === 'Escape' && setMenu(null)}>
            {[['inspect', 'Inspect resource'], ['copy', menu.arn ? 'Copy ARN' : 'Copy id'], ['focus', 'Focus node'], ['paths', 'Show related paths'], ['clear', 'Reset graph focus']].map(([a, l], i) => (
              <li key={a} role="none"><button role="menuitem" autoFocus={i === 0} type="button" onClick={() => runMenu(a)} className="w-full text-left px-2.5 h-7 rounded hover:bg-hover text-fg2 hover:text-fg">{l}</button></li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}
