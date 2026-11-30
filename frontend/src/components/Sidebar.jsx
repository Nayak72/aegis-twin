import { FileText, FlaskConical, LayoutDashboard, Network, Radar, ShieldCheck } from 'lucide-react'
import { NavLink } from 'react-router-dom'

const NAV = [
  ['/', 'Overview', LayoutDashboard],
  ['/cloud-twin', 'Cloud Twin', Network],
  ['/threat-intelligence', 'Threat Intelligence', Radar],
  ['/simulator', 'Containment Simulator', FlaskConical],
  ['/remediation', 'Remediation & Verification', ShieldCheck],
  ['/reports', 'Reports', FileText],
]

export default function Sidebar() {
  return (
    <aside className="hidden md:flex w-60 shrink-0 flex-col bg-side border-r border-line">
      <div className="flex items-center gap-2 px-5 h-14 border-b border-line">
        <svg width="22" height="22" viewBox="0 0 24 24" aria-hidden="true"><path fill="#6366F1" d="M12 2 4 5v6c0 5 3.4 9.7 8 11 4.6-1.3 8-6 8-11V5z" /><path fill="#06B6D4" d="M12 6.5 8 8v3.3c0 2.6 1.7 5 4 5.7 2.3-.7 4-3.1 4-5.7V8z" /></svg>
        <div>
          <div className="font-semibold leading-tight">AegisTwin</div>
          <div className="text-[10px] text-muted leading-tight">Security digital twin</div>
        </div>
      </div>
      <nav className="flex-1 p-3 space-y-1">
        {NAV.map(([to, label, Icon]) => (
          <NavLink key={to} to={to} end={to === '/'}
            className={({ isActive }) => `flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition ${isActive ? 'bg-accent/15 text-fg border border-accent/30' : 'text-muted hover:text-fg hover:bg-slate-800/60 border border-transparent'}`}>
            <Icon size={16} />{label}
          </NavLink>
        ))}
      </nav>
      <div className="p-4 text-[11px] text-muted border-t border-line">Isolated lab prototype · dummy data only</div>
    </aside>
  )
}

export { NAV }
