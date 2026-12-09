import { PlayCircle } from 'lucide-react'
import { useApp } from '../../context/AppContext'
import { EmptyState } from '../ui'
import { RunScenarioButton } from './ScenarioSelector'

export const STAGE_LABELS = { baseline: 'Baseline', attack: 'Attack', predicted: 'Predicted', actual: 'Actual', rolled_back: 'Rolled back', reset: 'Reset' }
export const STAGE_KIND = { baseline: 'approved baseline', attack: 'observed attack state', predicted: 'simulation prediction', actual: 'verified after remediation', rolled_back: 'after rollback', reset: 'after reset' }

export function useScenario() {
  const app = useApp()
  const sc = app.scenarios.find((s) => s.id === app.scenarioId) || null
  return { ...app, scenario: sc }
}

export function NeedsRun({ workspace, scenario, children, what = 'this view' }) {
  if (!workspace?.run) {
    return (
      <EmptyState icon={PlayCircle} title="This scenario has not been executed" action={<RunScenarioButton scenario={scenario} variant="primary" size="md" />}>
        Run it to populate {what}. Until then only the approved baseline and a labelled attack preview exist. Selecting a scenario never runs it.
      </EmptyState>
    )
  }
  return children
}
