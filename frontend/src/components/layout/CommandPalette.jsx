import { ArrowRight, CornerDownLeft, RefreshCw, Search } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useApp } from '../../context/AppContext'
import { scenarioNumber, shortTitle } from '../scenarios/meta'
import { Kbd, cx } from '../ui'
import { NAV } from './Sidebar'

// Navigation and read-only scenario selection only. It never runs, remediates, rolls back or resets anything.
export default function CommandPalette({ open, onClose }) {
  const nav = useNavigate()
  const { scenarios, selectScenario, bump } = useApp()
  const [q, setQ] = useState('')
  const [hi, setHi] = useState(0)
  const input = useRef(null)
  const restore = useRef(null)
  const commands = useMemo(() => [
    ...NAV.map(([to, label, icon]) => ({ id: `go:${to}`, group: 'Go to', label, icon, run: () => nav(to) })),
    ...scenarios.map((s) => ({ id: `sc:${s.id}`, group: 'View scenario', label: `${scenarioNumber(s)}  ${shortTitle(s)}`, icon: ArrowRight, run: () => selectScenario(s.id) })),
    { id: 'refresh', group: 'Workspace', label: 'Refresh selected workspace', icon: RefreshCw, run: () => bump() },
  ], [scenarios, nav, selectScenario, bump])
  const items = commands.filter((c) => c.label.toLowerCase().includes(q.trim().toLowerCase()) || c.group.toLowerCase().includes(q.trim().toLowerCase()))
  useEffect(() => {
    if (!open) return undefined
    restore.current = document.activeElement
    setQ(''); setHi(0)
    setTimeout(() => input.current?.focus(), 0)
    return () => restore.current?.focus?.()
  }, [open])
  useEffect(() => setHi(0), [q])
  if (!open) return null
  const exec = (c) => { onClose(); c?.run() }
  const onKey = (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); setHi((h) => Math.min(items.length - 1, h + 1)) }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setHi((h) => Math.max(0, h - 1)) }
    else if (e.key === 'Enter') { e.preventDefault(); exec(items[hi]) }
    else if (e.key === 'Escape') { e.preventDefault(); onClose() }
  }
  let lastGroup = null
  return (
    <div className="fixed inset-0 z-50 bg-black/50 fade-enter flex items-start justify-center pt-[12vh] px-3" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div role="dialog" aria-modal="true" aria-label="Command palette" onKeyDown={onKey} className="pop-enter w-full max-w-[560px] rounded-xl border border-line bg-raised shadow-2xl overflow-hidden">
        <div className="flex items-center gap-2 px-3.5 h-11 border-b border-line-subtle">
          <Search size={15} className="text-muted" aria-hidden />
          <input ref={input} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Go to a page or view a scenario…" aria-label="Command"
            role="combobox" aria-expanded="true" aria-controls="cmd-list" aria-activedescendant={items[hi] ? `cmd-${items[hi].id}` : undefined}
            className="flex-1 bg-transparent outline-none text-[14px] placeholder:text-muted" />
          <Kbd>Esc</Kbd>
        </div>
        <ul id="cmd-list" role="listbox" className="max-h-[360px] overflow-y-auto p-1.5">
          {!items.length && <li className="px-3 py-6 text-xs text-muted">No matching commands.</li>}
          {items.map((c, i) => {
            const header = c.group !== lastGroup ? (lastGroup = c.group) : null
            const Icon = c.icon
            return (
              <li key={c.id} role="presentation">
                {header && <div className="t-label px-2.5 pt-2 pb-1">{header}</div>}
                <div id={`cmd-${c.id}`} role="option" aria-selected={i === hi} onMouseEnter={() => setHi(i)} onClick={() => exec(c)}
                  className={cx('flex items-center gap-2.5 h-8 px-2.5 rounded-md cursor-pointer text-[13px]', i === hi ? 'bg-hover text-fg' : 'text-fg2')}>
                  <Icon size={14} className="text-muted" aria-hidden /><span className="flex-1 truncate">{c.label}</span>
                  {i === hi && <CornerDownLeft size={13} className="text-muted" aria-hidden />}
                </div>
              </li>
            )
          })}
        </ul>
      </div>
    </div>
  )
}
