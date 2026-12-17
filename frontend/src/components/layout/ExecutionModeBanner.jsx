import { useApp } from '../../context/AppContext'
import { executionMode } from '../../lib/outcomes'

// Persistent notice when Firebase Spark connection / identity validation has failed.
export default function ExecutionModeBanner() {
  const { status } = useApp()
  const mode = executionMode(status)
  if (mode.id !== 'firebase_disconnected' && mode.id !== 'gcp_disconnected') return null
  const dry = mode.id === 'firebase_dry_run'
  return (
    <div role="status" aria-live="polite" data-testid="execution-mode-banner"
      className={`shrink-0 border-b px-3 md:px-5 py-1.5 text-xs ${dry ? 'border-warn/35 bg-warn-muted' : 'border-bad/35 bg-bad-muted'}`}>
      <span className={`font-medium mr-1 ${dry ? 'text-warn' : 'text-bad'}`}>{mode.label}.</span>
      <span className="text-fg2">{mode.detail}</span>
    </div>
  )
}
