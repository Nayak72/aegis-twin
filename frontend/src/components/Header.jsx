import { Activity, Cloud, Database, Menu, ShieldAlert, ShieldCheck } from 'lucide-react'
import { useState } from 'react'
import { NavLink } from 'react-router-dom'
import { useApp } from '../context/AppContext'
import { NAV } from './Sidebar'

function Chip({ icon: Icon, label, value, tone }) {
  return (
    <div className="flex items-center gap-1.5 rounded-lg border border-line bg-card px-2.5 py-1 text-xs" title={label}>
      <Icon size={13} className={tone} />
      <span className="text-muted hidden lg:inline">{label}:</span>
      <span className={`font-medium ${tone}`}>{value}</span>
    </div>
  )
}

export default function Header() {
  const { status, statusError } = useApp()
  const [open, setOpen] = useState(false)
  const mode = status?.mode
  const mon = status?.monitoring
  return (
    <header className="h-14 shrink-0 border-b border-line bg-side/80 backdrop-blur flex items-center gap-2 px-4">
      <button className="md:hidden p-1 text-muted" onClick={() => setOpen(!open)} aria-label="Menu"><Menu size={18} /></button>
      <div className="md:hidden font-semibold">AegisTwin</div>
      <div className="flex-1" />
      {statusError ? (
        <Chip icon={ShieldAlert} label="Backend" value="unreachable" tone="text-bad" />
      ) : status ? (
        <div className="flex flex-wrap gap-2 justify-end">
          <Chip icon={Database} label="Mode" value={mode === 'fixture' ? 'Fixture' : 'AWS'} tone={mode === 'fixture' ? 'text-accent2' : 'text-ok'} />
          <Chip icon={Cloud} label="AWS" value={status.aws_connection === 'not_applicable' ? 'not used' : status.aws_connection}
            tone={status.aws_connection === 'connected' ? 'text-ok' : status.aws_connection === 'not_applicable' ? 'text-muted' : 'text-bad'} />
          <Chip icon={Activity} label="Monitoring" value={mon ? `${mon.source}${mon.connected ? '' : ' (down)'}` : '—'}
            tone={mon?.connected ? 'text-ok' : 'text-warn'} />
          <Chip icon={mode === 'aws' && !status.dry_run ? ShieldAlert : ShieldCheck} label="Execution" value={status.execution}
            tone={mode === 'aws' && !status.dry_run ? 'text-bad' : 'text-ok'} />
          <Chip icon={Database} label="Last discovery" value={status.last_discovery ? new Date(status.last_discovery).toLocaleTimeString() : 'never'}
            tone={status.last_discovery_error ? 'text-bad' : 'text-fg'} />
        </div>
      ) : <span className="text-xs text-muted">Connecting…</span>}
      {open && (
        <div className="absolute top-14 left-0 right-0 z-40 bg-side border-b border-line p-2 md:hidden">
          {NAV.map(([to, label]) => <NavLink key={to} to={to} onClick={() => setOpen(false)} className="block px-3 py-2 text-sm">{label}</NavLink>)}
        </div>
      )}
    </header>
  )
}
