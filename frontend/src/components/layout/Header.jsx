import { Menu } from 'lucide-react'
import { useLocation } from 'react-router-dom'
import { useApp } from '../../context/AppContext'
import ScenarioSelector, { RunScenarioButton } from '../scenarios/ScenarioSelector'
import { executionMode } from '../../lib/outcomes'
import { StatusDot, Tooltip } from '../ui'
import { NAV } from './Sidebar'

export default function Header({ onMenu }) {
  const { status, statusError, scenarios, scenarioId, workflow, workflowMode, viewedWorkflow, workspaceView, setWorkspaceView } = useApp()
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
      {status?.mode === 'aws' && status?.dry_run === false && <div className="hidden sm:block"><RunScenarioButton scenario={scenario} variant="ghost" /></div>}
      <div className="flex-1" />
      <div className="flex items-center gap-4 text-xs whitespace-nowrap">
        {statusError ? <StatusDot tone="bad">Backend unreachable</StatusDot> : status && <>
          <Tooltip label={mode.detail} align="end"><StatusDot tone={mode.tone}>
            <span className="hidden sm:inline">{mode.label}</span><span className="sm:hidden">{mode.short}</span></StatusDot></Tooltip>
          <span className="hidden lg:inline-flex"><Tooltip label={mon?.note} align="end"><StatusDot tone={mon?.connected ? 'ok' : 'warn'}>{mon?.source === 'fixture-replay' ? 'Replay monitoring' : `Monitoring ${mon?.connected ? 'connected' : 'down'}`}</StatusDot></Tooltip></span>
        </>}
      </div>
    </header>
    {workflowMode && workflow && <div className="shrink-0 border-b border-line-subtle px-3 md:px-5 py-1 text-xs text-muted" role="status">{workflowMode === 'fixture' ? 'Fixture' : 'AWS rehearsal · simulated'} · {workflow.scenario_id} · {workflow.stage.replaceAll('_', ' ')} · {workflow.status.toLowerCase()}{workflow.error ? ` · ${workflow.error}` : ''}</div>}
    {workflowMode === 'aws_rehearsal' && viewedWorkflow?.scenario_id === scenarioId && <div className="shrink-0 border-b border-line-subtle px-3 md:px-5 py-1 text-xs text-muted">Viewing {workspaceView === 'live' ? 'live / historical workspace' : 'simulated rehearsal'} · <button type="button" className="text-accent underline" onClick={() => setWorkspaceView(workspaceView === 'live' ? 'rehearsal' : 'live')}>{workspaceView === 'live' ? 'View rehearsal' : 'View live / historical workspace'}</button></div>}
    </>
  )
}
