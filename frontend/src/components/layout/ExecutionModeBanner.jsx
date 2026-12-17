import { useApp } from '../../context/AppContext'
import { executionMode } from '../../lib/outcomes'

// Persistent notice when GCP connection / identity validation has failed.
// Dry-run guard is shown by LabControlBar (fail-closed guard).
export default function ExecutionModeBanner() {
  const { status } = useApp()
  const mode = executionMode(status)
  if (mode.id !== 'gcp_disconnected') return null
  const dry = mode.id === 'gcp_dry_run'
  return (
    <div role="status" aria-live="polite" data-testid="execution-mode-banner"
      className={`shrink-0 border-b px-3 md:px-5 py-1.5 text-xs ${dry ? 'border-warn/35 bg-warn-muted' : 'border-bad/35 bg-bad-muted'}`}>
      <span className={`font-medium mr-1 ${dry ? 'text-warn' : 'text-bad'}`}>{mode.label}.</span>
      <span className="text-fg2">{mode.detail}</span>
    </div>
  )
}
