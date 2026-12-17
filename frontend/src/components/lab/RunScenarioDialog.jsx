import { Play } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api } from '../../api/client'
import { useApp } from '../../context/AppContext'
import { healthLabel, healthTone } from '../../lib/outcomes'
import { ChangeList, ConfirmDialog, Notice, SkeletonRows, StatusDot } from '../ui'

// Global (header-launched) Live Firebase run dialog: server-side preview -> explicit operator authorization -> start.
// Fixture mode starts directly (no cloud change, no dialog). The preview is persisted server-side.
export default function RunScenarioDialog() {
  const { runDialog, setRunDialog, startScenario, busyAction, scenarios, operatorSession, setSignInOpen } = useApp()
  const [preview, setPreview] = useState(null)
  const [error, setError] = useState(null)
  const [scopeMode, setScopeMode] = useState('activation_and_containment')
  const [maxDisruption, setMaxDisruption] = useState(null)
  const sid = runDialog?.scenarioId
  useEffect(() => {
    setPreview(null); setError(null); setMaxDisruption(null); setScopeMode('activation_and_containment')
    if (!sid) return undefined
    if (!operatorSession?.authenticated) { setRunDialog(null); setSignInOpen(true); return undefined }
    let live = true
    api.workflowPreview(sid, { reenable_service_accounts: true }).then((p) => { if (live) setPreview(p) }).catch((e) => { if (live) setError(e) })
    return () => { live = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sid])
  const sc = scenarios.find((s) => s.id === sid)
  const env = preview?.default_containment_envelope
  const envelope = maxDisruption ?? env?.max_disruption ?? 0.3
  const confirm = async (name) => {
    const r = await startScenario(sid, { preview, approvedBy: name, scopeMode, maxDisruption: scopeMode === 'activation_and_containment' ? envelope : undefined })
    if (r) setRunDialog(null)
  }
  return (
    <ConfirmDialog open={!!sid} onCancel={() => setRunDialog(null)} onConfirm={confirm} danger width={780} icon={Play}
      busy={busyAction === 'start'} blocked={!preview || !preview.eligible}
      title={`Run scenario ${sc?.number ?? ''} · ${sc?.title || sid || ''} in Live Firebase`} confirmLabel="Authorize and start">
      {error && <Notice tone="bad" title="Preview failed.">{error.message}</Notice>}
      {!preview && !error && <SkeletonRows rows={5} />}
      {preview && <>
        <Notice tone="bad" title="Live Firebase Spark execution.">Restores the verified baseline, archives any active run, activates this scenario in the configured Firebase Spark project and runs every stage automatically. It may pause when containment requires separate authorization.</Notice>
        {preview.workflow_budget && <p className="text-xs text-fg2">
          This run needs about {preview.workflow_budget.estimated_ops} Firestore operations.
          {' '}{preview.workflow_budget.remaining_ops} remain in today’s local budget,
          excluding {preview.workflow_budget.reset_reserve_ops} reserved for recovery.
        </p>}
        {preview.blockers?.length > 0 && <Notice tone="bad" title="Blocked — nothing will be changed.">
          <ul className="list-disc pl-4">{preview.blockers.map((b, i) => <li key={i}><span className="mono">{b.code}</span>: {b.detail}</li>)}</ul></Notice>}
        {preview.disruption_disclosure && <Notice tone="warn" title="Expected legitimate-service disruption.">{preview.disruption_disclosure.summary}</Notice>}
        {preview.will_archive_previous && <p className="text-xs">Active run <span className="mono">{preview.active_run?.run_id}</span> will be archived first (its report is frozen).</p>}
        {preview.preconditions?.length > 0 && <ul className="space-y-1">{preview.preconditions.map((c) => <li key={c.check} className="text-xs"><StatusDot tone={healthTone(c)}>{healthLabel(c)} · {c.detail || c.check}</StatusDot></li>)}</ul>}
        <div><div className="t-label mb-1.5">Baseline restoration</div><ChangeList changes={preview.baseline_restoration} /></div>
        <div><div className="t-label mb-1.5">Scenario setup</div><ChangeList changes={preview.scenario_setup} /></div>
        {preview.known_sessions?.length > 0 && <Notice tone="warn" title="Retained Firebase ID token sessions.">{preview.known_sessions.length} retained ID token session(s) from earlier runs are still within lifetime; restoration keeps session_controls enforcement active.</Notice>}
        <fieldset className="text-xs space-y-1.5 border border-line-subtle rounded-md p-3">
          <legend className="t-label px-1">Containment authorization envelope</legend>
          <label className="flex items-center gap-2"><input type="radio" name="scope" checked={scopeMode === 'activation_and_containment'} onChange={() => setScopeMode('activation_and_containment')} />
            Pre-authorize containment within: max disruption
            <input type="number" min={0} max={1} step={0.05} value={envelope} disabled={scopeMode !== 'activation_and_containment'} onChange={(e) => setMaxDisruption(Number(e.target.value))}
              className="w-20 h-7 rounded-md bg-panel2 border border-line px-2 num" aria-label="Maximum containment disruption" />
            · targets {env?.allowed_targets?.join(', ')}</label>
          <label className="flex items-center gap-2"><input type="radio" name="scope" checked={scopeMode === 'activation_only'} onChange={() => setScopeMode('activation_only')} />
            Activation only — pause for a separate containment authorization</label>
          <p className="t-meta">A containment outside this envelope (strategy, targets, operation types, disruption) pauses at WAITING_FOR_CONTAINMENT_AUTHORIZATION. Every authorization is revalidated before each change.</p>
        </fieldset>
        <p className="text-xs text-muted">Guardrails: {preview.guardrail_visibility} · lab health {preview.lab_health} · activation digest <span className="mono">{preview.activation_digest}</span> · preview expires {new Date(preview.expires_at).toLocaleTimeString()}</p>
      </>}
    </ConfirmDialog>
  )
}
