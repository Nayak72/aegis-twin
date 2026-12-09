import { ChevronDown } from 'lucide-react'
import { useState } from 'react'
import { LAYER_NAMES } from './graphLayout'

function Line({ style, color, children }) {
  return <span className="inline-flex items-center gap-1.5"><span className="w-6" style={{ borderTop: `${style === 'thick' ? 2 : 1.5}px ${style === 'thick' ? 'solid' : style} ${color}` }} aria-hidden />{children}</span>
}

export default function GraphLegend({ diff = false, defaultOpen = false }) {
  const [open, setOpen] = useState(defaultOpen)
  return (
    <div className="text-[11px] text-muted" aria-label="Graph legend">
      <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className="inline-flex items-center gap-1 hover:text-fg2">
        <ChevronDown size={12} className={open ? '' : '-rotate-90'} aria-hidden />Legend
      </button>
      {open && (
        <div className="mt-2 flex flex-wrap gap-x-5 gap-y-1.5 fade-enter">
          <Line style="solid" color="var(--graph-edge)">Effective permission</Line>
          <Line style="dashed" color="var(--graph-edge)">Can assume</Line>
          <Line style="thick" color="var(--graph-attack)">Attack path</Line>
          <Line style="dashed" color="var(--graph-unknown)">Unknown authorization</Line>
          <Line style="dotted" color="var(--graph-edge)">Legitimate dependency</Line>
          {diff && <Line style="dashed" color="var(--graph-blocked)">✕ Blocked / removed (not traversable)</Line>}
          {diff && <Line style="thick" color="var(--warning)">+ Added</Line>}
          <span>⚑ affected identity · ⚠ exposed critical asset · ✓ ◐ ✕ ■ ? service operational / degraded / unavailable / stopped / unknown</span>
          <span>Columns: {LAYER_NAMES.join(' → ')}</span>
        </div>
      )}
    </div>
  )
}
