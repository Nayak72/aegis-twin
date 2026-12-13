import { Menu } from 'lucide-react'
import { useLocation } from 'react-router-dom'
import { useApp } from '../../context/AppContext'
import ScenarioSelector, { RunScenarioButton } from '../scenarios/ScenarioSelector'
import { executionMode } from '../../lib/outcomes'
import { LAB_HEALTH } from '../../lib/workflow'
import { OperatorBadge } from '../lab/LabControlBar'
import { StatusDot, Tooltip } from '../ui'
import { NAV } from './Sidebar'

export default function Header({ onMenu }) {
  const { status, statusError, scenarios, scenarioId, labHealth } = useApp()
  const { pathname } = useLocation()
  const page = NAV.find(([to]) => to === pathname)?.[1] || 'Not found'
  const scenario = scenarios.find((s) => s.id === scenarioId)
  const mon = status?.monitoring
  const mode = executionMode(status)
  return (
    <><header className="h-12 shrink-0 border-b border-line-subtle bg-bg flex items-center gap-3 px-3 md:px-5">
      <button type="button" className="md:hidden p-1.5 -ml-1 text-fg2 rounded-md hover:bg-hover" onClick={onMenu} aria-label="Open navigation"><Menu size={17} /></button>
      <nav aria-label="Breadcrumb" className="hidden lg:flex items-center gap-1.5 text-[13px] text-muted shrink-0">
        <span>Workspace</span><span aria-hidden>/</span><span className="text-fg font-medium" aria-current="page">{page}</span>
      </nav>
      <div className="hidden lg:block w-px h-5 bg-line" aria-hidden />
      <ScenarioSelector />
      <div className="hidden sm:block"><RunScenarioButton scenario={scenario} variant="ghost" /></div>
      <div className="flex-1" />
      <div className="flex items-center gap-4 text-xs whitespace-nowrap">
        {statusError ? <StatusDot tone="bad">Backend unreachable</StatusDot> : status && <>
          <Tooltip label={mode.detail} align="end"><StatusDot tone={mode.tone}>
            <span className="hidden sm:inline">{mode.label}</span><span className="sm:hidden">{mode.short}</span></StatusDot></Tooltip>
          {labHealth && <span className="hidden md:inline-flex" data-testid="lab-health"><StatusDot tone={LAB_HEALTH[labHealth]?.[0] || 'warn'}>{LAB_HEALTH[labHealth]?.[1] || labHealth}</StatusDot></span>}
          <OperatorBadge />
          <span className="hidden lg:inline-flex"><Tooltip label={mon?.note} align="end"><StatusDot tone={mon?.connected ? 'ok' : 'warn'}>{mon?.source === 'fixture-replay' ? 'Replay monitoring' : `Monitoring ${mon?.connected ? 'connected' : 'down'}`}</StatusDot></Tooltip></span>
        </>}
      </div>
    </header>
    </>
  )
}
