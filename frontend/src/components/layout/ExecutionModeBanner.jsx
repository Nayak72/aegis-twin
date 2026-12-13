import { useApp } from '../../context/AppContext'
import { executionMode } from '../../lib/outcomes'

// Persistent, slim notice for the modes in which an action does NOT do what its label might suggest:
// dry run (previews only) and AWS disconnected / identity not validated (nothing can be executed or verified).
// Fixture and live modes are shown by the header indicator only.
export default function ExecutionModeBanner() {
  const { status } = useApp()
  const mode = executionMode(status)
  if (mode.id !== 'aws_disconnected') return null // dry run is shown by LabControlBar (fail-closed guard)
  const dry = mode.id === 'aws_dry_run'
  return (
    <div role="status" aria-live="polite" data-testid="execution-mode-banner"
      className={`shrink-0 border-b px-3 md:px-5 py-1.5 text-xs ${dry ? 'border-warn/35 bg-warn-muted' : 'border-bad/35 bg-bad-muted'}`}>
      <span className={`font-medium mr-1 ${dry ? 'text-warn' : 'text-bad'}`}>{mode.label}.</span>
      <span className="text-fg2">{dry ? 'Scenario activation, remediation and lab reset are previewed only. Rehearsals use a separate model and synthetic evidence; no AWS configuration is changed and no live run is activated.' : mode.detail}</span>
    </div>
  )
}
