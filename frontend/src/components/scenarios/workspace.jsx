import { AlertTriangle, Archive, PlayCircle } from 'lucide-react'
import { useCallback, useRef, useState } from 'react'
import { useApp } from '../../context/AppContext'
import { EmptyState, ErrorState, Notice, SkeletonRows, fmtTime, lifecycleLabel } from '../ui'
import { RunScenarioButton } from './ScenarioSelector'

export const STAGE_LABELS = { baseline: 'Baseline', attack: 'Attack', predicted: 'Predicted', actual: 'Actual', rolled_back: 'Rolled back', reset: 'Reset' }
export const STAGE_KIND = { baseline: 'approved baseline', attack: 'observed attack state', predicted: 'simulation prediction', actual: 'verified after remediation', rolled_back: 'after rollback', reset: 'after reset' }

// Every scenario run is driven by the universal workflow: pages show its results and stages; there are no manual
// per-step mutations. Kept for callers that ask whether the viewed run belongs to a workflow.
export function isAutomatedWorkspace(_status, workflow, scenarioId, runId) {
  return !!workflow && workflow.scenario_id === scenarioId && (!runId || !workflow.run_id || workflow.run_id === runId)
}

export function useScenario() {
  const app = useApp()
  const sc = app.scenarios.find((s) => s.id === app.scenarioId) || null
  return { ...app, scenario: sc }
}

// loading | never_executed | active | historical | failed | unavailable
export function workspaceState({ workspace, workspaceError, workspaceLoading }) {
  if (workspaceError && !workspace) return 'unavailable'
  if (workspaceLoading || !workspace) return 'loading'
  if (workspace.never_executed) return 'never_executed'
  if (workspace.status === 'FAILED' || workspace.recovery?.required) return 'failed'
  return workspace.active ? 'active' : 'historical'
}

function StateBanner({ state, workspace, scenario }) {
  if (state === 'historical') {
    const run = workspace.run
    return (
      <Notice tone="info" title="Historical run — read-only." className="mb-4">
        Run <span className="mono">{run.run_id}</span> ({lifecycleLabel(workspace.last_completed_status)} before it was {String(run.status).toLowerCase()}
        {run.updated_at ? `, ${fmtTime(run.updated_at)}` : ''}). This is saved evidence, not the current lab configuration.
        <span className="inline-flex ml-2 align-middle"><RunScenarioButton scenario={scenario} variant="ghost" /></span>
      </Notice>
    )
  }
  if (state === 'failed') {
    const rec = workspace.recovery
    return (
      <Notice tone="bad" title="Recovery required." className="mb-4">
        {rec?.reason || 'The last operation failed.'} {rec?.next_action ? `Next: ${rec.next_action}.` : ''}
      </Notice>
    )
  }
  return null
}

// Banner only (pages such as Cloud Twin also render for never-executed scenarios).
export function WorkspaceBanner() {
  const { workspace, workspaceError, workspaceLoading, scenario } = useScenario()
  const state = workspaceState({ workspace, workspaceError, workspaceLoading })
  return <StateBanner state={state} workspace={workspace} scenario={scenario} />
}

// One gate for every workspace page: distinct loading / never-executed / active / historical / failed / unavailable views.
export function WorkspaceGate({ children, what = 'this view' }) {
  const { workspace, workspaceError, workspaceLoading, scenario, workspaceStale, reloadWorkspace, viewedWorkflow } = useScenario()
  const state = workspaceState({ workspace, workspaceError, workspaceLoading })
  if (state === 'loading') return <SkeletonRows rows={5} />
  if (state === 'unavailable') {
    return <ErrorState error={workspaceError} title="Scenario workspace unavailable"
      action={<button type="button" className="text-xs underline" onClick={() => reloadWorkspace()}>Retry</button>} />
  }
  if (state === 'never_executed') {
    return (
      <EmptyState icon={PlayCircle} title={viewedWorkflow && viewedWorkflow.stage !== 'REPORT_READY' ? 'Workflow starting' : 'This scenario has not been executed'}
        action={<RunScenarioButton scenario={scenario} variant="primary" size="md" />}>
        {viewedWorkflow && viewedWorkflow.stage !== 'REPORT_READY'
          ? `The workflow is at "${viewedWorkflow.stage.replaceAll('_', ' ').toLowerCase()}"; ${what} appears here as soon as the scenario run exists.`
          : viewedWorkflow && !viewedWorkflow.run_id ? `The last workflow ended ${viewedWorkflow.status.toLowerCase()} before a run was created (${viewedWorkflow.error_message || 'see its report'}). Run it again to populate ${what}.`
            : `Run it to populate ${what}: one action runs every applicable stage. Selecting a scenario never runs it.`}
      </EmptyState>
    )
  }
  return (
    <>
      {workspaceStale && <Notice tone="warn" title="Connection problem." className="mb-4"><AlertTriangle size={12} className="inline mr-1" />Showing the last workspace data received; it may be out of date.</Notice>}
      <StateBanner state={state} workspace={workspace} scenario={scenario} />
      {children}
    </>
  )
}

export function HistoricalTag() {
  return <span className="inline-flex items-center gap-1 text-[11px] text-info"><Archive size={12} aria-hidden />read-only</span>
}

// Runs one mutation at a time; results are applied/notified only if the workspace scope is unchanged when they resolve.
export function useScopedAction() {
  const { notify, bump, scopeRef } = useApp()
  const [busy, setBusy] = useState(null)
  const inflight = useRef(false)
  const run = useCallback(async (name, fn, feedback) => {
    if (inflight.current) return null
    inflight.current = true
    setBusy(name)
    const scope = scopeRef.current
    try {
      const r = await fn()
      if (scopeRef.current !== scope) return null // the user switched scenario/run/simulation meanwhile
      if (feedback) { const f = feedback(r); if (f) notify(f.message, f.kind) }
      bump()
      return r
    } catch (e) {
      if (scopeRef.current === scope) notify(e.message, 'error')
      return null
    } finally {
      inflight.current = false
      setBusy(null)
    }
  }, [notify, bump, scopeRef])
  return { busy, run }
}
