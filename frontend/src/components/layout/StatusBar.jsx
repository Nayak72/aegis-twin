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
      {run ? <span>run <span className="mono text-fg2">{run.run_id}</span> · {run.active ? 'active' : <span className="text-info">historical · read-only</span>}</span> : <span>never executed</span>}
      {rev && <span>revision <span className="mono text-fg2">{rev}</span></span>}
      {updated && <span>updated <span className="num text-fg2">{fmtClock(updated)}</span></span>}
      {workspace?.data_sources?.length > 0 && <span>evidence <span className="text-fg2">{workspace.data_sources.join(' · ')}</span></span>}
      <span>lab <span className="text-fg2">{status?.mode === 'fixture' ? 'fixture' : status?.dry_run ? 'AWS dry run' : 'AWS live'}</span></span>
      {otherActive && <span className="text-warn">Lab is running {scenarioNumber(otherActive)} · {shortTitle(otherActive)}</span>}
    </div>
  )
}
