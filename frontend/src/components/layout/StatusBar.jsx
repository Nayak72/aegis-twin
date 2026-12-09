import { useApp } from '../../context/AppContext'
import { scenarioNumber, shortTitle } from '../scenarios/meta'
import { LifecycleStatus, fmtClock } from '../ui'

// Compact workspace context: what is being viewed vs what is active in the shared lab.
export default function StatusBar() {
  const { workspace, scenarios, scenarioId, activeRun, status } = useApp()
  const sc = scenarios.find((s) => s.id === scenarioId)
  if (!sc) return null
  const run = workspace?.run
  const otherActive = activeRun && activeRun.scenario_id !== scenarioId ? scenarios.find((s) => s.id === activeRun.scenario_id) : null
  const rev = workspace?.simulation?.environment_revision || workspace?.analysis?.environment_revision || run?.baseline_revision
  const updated = run?.updated_at
  return (
    <div className="h-9 shrink-0 border-b border-line-subtle bg-bg flex items-center gap-4 px-3 md:px-5 text-xs text-muted overflow-x-auto whitespace-nowrap" aria-label="Workspace status">
      <span className="mono">{sc.id}</span>
      <LifecycleStatus status={workspace?.status || sc.status} />
      {run ? <span>run <span className="mono text-fg2">{run.run_id}</span> · {run.active ? 'active' : 'historical'}</span> : <span>not run</span>}
      {rev && <span>revision <span className="mono text-fg2">{rev}</span></span>}
      {updated && <span>updated <span className="num text-fg2">{fmtClock(updated)}</span></span>}
      <span>source <span className="text-fg2">{status?.mode === 'fixture' ? 'fixture replay' : 'AWS'}</span></span>
      {otherActive && <span className="text-warn">Lab is running {scenarioNumber(otherActive)} · {shortTitle(otherActive)}</span>}
    </div>
  )
}
