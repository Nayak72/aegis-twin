import { ChevronsLeft, ChevronsRight, Crosshair, FileText, FlaskConical, LayoutGrid, Network, Radar, RotateCcw, Search, ShieldCheck } from 'lucide-react'
import { NavLink } from 'react-router-dom'
import { useApp } from '../../context/AppContext'
import { Kbd, StatusDot, Tooltip, cx } from '../ui'
import { useResetLab } from './useResetLab'

export const NAV = [
  ['/', 'Overview', LayoutGrid],
  ['/cloud-twin', 'Cloud Twin', Network],
  ['/threat-intelligence', 'Threat Intelligence', Radar],
  ['/analysis', 'Attack Analysis', Crosshair],
  ['/simulator', 'Containment Simulator', FlaskConical],
  ['/remediation', 'Remediation', ShieldCheck],
  ['/reports', 'Reports', FileText],
]

export function Wordmark({ collapsed }) {
  return (
    <div className="flex items-center gap-2.5 min-w-0">
      <svg width="20" height="20" viewBox="0 0 20 20" aria-hidden className="shrink-0">
        <path d="M10 1.5 3 4.2v5.1c0 4.3 2.9 7.9 7 9.2 4.1-1.3 7-4.9 7-9.2V4.2z" fill="none" stroke="var(--text-secondary)" strokeWidth="1.4" strokeLinejoin="round" />
        <path d="M10 5.5v9.2c2.3-.9 3.9-3 3.9-5.5V7z" fill="var(--accent)" />
      </svg>
      {!collapsed && (
        <div className="min-w-0 leading-tight">
          <div className="text-[13px] font-semibold tracking-tight">AegisTwin</div>
          <div className="text-[10.5px] text-muted truncate">Cloud Security Workspace</div>
        </div>
      )}
    </div>
  )
}

function Item({ to, label, icon: Icon, collapsed, onNavigate }) {
  const link = (
    <NavLink to={to} end={to === '/'} onClick={onNavigate} aria-label={collapsed ? label : undefined}
      className={({ isActive }) => cx('group flex items-center gap-2.5 h-8 rounded-md px-2 text-[13px] font-medium transition-colors transition-std',
        isActive ? 'bg-selected text-fg' : 'text-fg2 hover:bg-hover hover:text-fg', collapsed && 'justify-center px-0 w-9')}>
      {({ isActive }) => <><Icon size={16} className={isActive ? 'text-accent' : 'text-muted group-hover:text-fg2'} aria-hidden />{!collapsed && <span className="truncate">{label}</span>}</>}
    </NavLink>
  )
  return collapsed ? <Tooltip label={label} side="bottom">{link}</Tooltip> : link
}

export default function Sidebar({ collapsed, onToggle, onSearch, mobile, onNavigate }) {
  const { status, statusError } = useApp()
  const reset = useResetLab()
  const mode = status?.mode
  const connState = status?.cloud_connection
  const conn = statusError ? ['bad', 'Backend unreachable'] : !status ? ['off', 'Connecting'] : mode === 'fixture' ? ['info', 'Fixture lab'] :
    connState === 'connected' ? ['ok', 'Firebase connected'] : ['bad', 'Firebase disconnected']
  const region = status?.config?.firebase_project_id || status?.config?.region
  return (
    <aside aria-label="Primary" className={cx('flex flex-col h-full bg-sidebar border-r border-line-subtle transition-[width] duration-200 ease-[var(--ease-standard)]',
      collapsed ? 'w-14' : 'w-[220px]', mobile && 'w-[260px]')}>
      <div className={cx('flex items-center h-12 px-3 shrink-0', collapsed ? 'justify-center' : 'justify-between')}>
        <Wordmark collapsed={collapsed} />
      </div>
      <div className={cx('px-2 pb-2', collapsed && 'flex justify-center')}>
        {collapsed ? <Tooltip label="Search (Ctrl K)"><button type="button" aria-label="Search" onClick={onSearch} className="w-9 h-8 flex items-center justify-center rounded-md text-muted hover:bg-hover hover:text-fg"><Search size={15} /></button></Tooltip> : (
          <button type="button" onClick={onSearch} className="w-full flex items-center gap-2 h-8 rounded-md border border-line-subtle bg-panel px-2 text-muted hover:text-fg2 hover:border-line text-[13px]">
            <Search size={14} aria-hidden /><span className="flex-1 text-left">Search</span><Kbd>Ctrl K</Kbd>
          </button>
        )}
      </div>
      <nav className={cx('flex-1 overflow-y-auto px-2 space-y-0.5', collapsed && 'flex flex-col items-center')}>
        {!collapsed && <div className="t-label px-2 pt-3 pb-1.5">Workspace</div>}
        {NAV.map(([to, label, icon]) => <Item key={to} to={to} label={label} icon={icon} collapsed={collapsed} onNavigate={onNavigate} />)}
      </nav>
      <div className={cx('border-t border-line-subtle p-2 space-y-1', collapsed && 'flex flex-col items-center')}>
        {!collapsed ? (
          <>
            <div className="t-label px-2 pt-1 pb-1">Lab environment</div>
            <div className="px-2 space-y-1.5 text-xs">
              <StatusDot tone={conn[0]}>{conn[1]}</StatusDot>
              <div className="flex justify-between text-muted"><span>Execution</span><span className={cx('font-medium', mode === 'firebase' && !status?.dry_run ? 'text-bad' : 'text-fg2')}>{mode === 'fixture' ? 'Simulated' : status?.dry_run ? 'Dry run' : status ? 'Live Spark' : '—'}</span></div>
              {region && <div className="flex justify-between text-muted"><span>Project</span><span className="mono text-fg2 truncate max-w-[120px]">{region}</span></div>}
            </div>
            <button type="button" onClick={reset.open} className="w-full mt-1 flex items-center gap-2 h-8 rounded-md px-2 text-[13px] text-fg2 hover:bg-hover hover:text-fg">
              <RotateCcw size={15} className="text-muted" aria-hidden />Reset lab…
            </button>
          </>
        ) : (
          <Tooltip label={conn[1]}><span className="w-9 h-6 flex items-center justify-center"><StatusDot tone={conn[0]}><span className="sr-only">{conn[1]}</span></StatusDot></span></Tooltip>
        )}
        {!mobile && (
          <button type="button" onClick={onToggle} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className={cx('flex items-center gap-2 h-8 rounded-md px-2 text-xs text-muted hover:bg-hover hover:text-fg', collapsed ? 'w-9 justify-center' : 'w-full')}>
            {collapsed ? <ChevronsRight size={15} /> : <><ChevronsLeft size={15} />Collapse</>}
          </button>
        )}
      </div>
      {reset.dialog}
    </aside>
  )
}
