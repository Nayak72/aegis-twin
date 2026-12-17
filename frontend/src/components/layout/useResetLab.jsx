import { RotateCcw } from 'lucide-react'
import { useState } from 'react'
import { api } from '../../api/client'
import { useApp } from '../../context/AppContext'
import { resetFeedback } from '../../lib/outcomes'
import { ChangeList, ConfirmDialog, Notice } from '../ui'

// Lab Reset (restore allowlisted baseline, verify, archive the active run) — distinct from Rollback.
// Runs through the backend's 11-stage reset under the same LabController reservation + mutation lock; a reset during
// an evidence/authorization wait first cancels that workflow (its run and evidence are preserved).
export function useResetLab() {
  const { notify, fixture, resetLab, busyAction, eligibility, operatorSession, setSignInOpen } = useApp()
  const [preview, setPreview] = useState(null)
  const [busy, setBusy] = useState(false)
  const open = async () => {
    if (!fixture && !operatorSession?.authenticated) { setSignInOpen(true); return }
    setBusy(true)
    try { setPreview(await api.resetPreview({ reenable_service_accounts: true })) } catch (e) { notify(e.message, 'error') } finally { setBusy(false) }
  }
  const confirm = async (name) => {
    const r = await resetLab({ approvedBy: name, operationToken: preview.operation_token, reenableServiceAccounts: true,
      coordinate: !!(preview.requires_workflow_coordination || eligibility.reset_requires_coordination) })
    if (r) { const f = resetFeedback(r); notify(f.message, f.kind) }
    setPreview(null)
  }
  const coordinated = !!(preview?.requires_workflow_coordination || eligibility.reset_requires_coordination)
  const dialog = (
    <ConfirmDialog open={!!preview} title="Reset the lab to the approved baseline" confirmLabel="Reset lab" danger={!fixture}
      busy={busy || busyAction === 'reset'} blocked={!!preview?.dry_run_blocked} icon={RotateCcw} onCancel={() => setPreview(null)} onConfirm={confirm}>
      {preview && <>
        {preview.dry_run_blocked && <Notice tone="warn" title="Blocked by AEGIS_DRY_RUN.">Live Firebase reset fails closed while AEGIS_DRY_RUN=true.</Notice>}
        <Notice tone={fixture ? 'info' : 'bad'} title={fixture ? 'Fixture lab.' : 'Live Firebase Spark lab.'}>
          Restores approved Firebase entitlements, custom claims, Document Service access, and default-deny Firestore Security Rules, preserves session_controls while elevated ID tokens remain within lifetime, verifies configuration and legitimate services, then archives the active run. {preview.never_runs}
        </Notice>
        {coordinated && <Notice tone="warn" title="Active workflow will be cancelled.">The waiting workflow {preview.active_workflow?.workflow_id ? <span className="mono">{preview.active_workflow.workflow_id}</span> : ''} is cancelled first; its run, evidence and report are preserved, then ownership transfers to this reset.</Notice>}
        {preview.active_run && <p>Run <span className="mono">{preview.active_run.run_id}</span> ({preview.active_run.scenario_id}) will be archived; its authorizations and simulations become invalid.</p>}
        {preview.known_sessions?.length > 0 && <Notice tone="warn" title="Retained Firebase ID token sessions.">
          {preview.known_sessions.map((k) => `${k.target_service_account || k.role} token issued to ${k.source_identity || k.issued_to} (expires ${k.expires_at || 'unknown'})`).join('; ')}. Removing custom claims does not invalidate minted Firebase ID tokens; session_controls restrictions remain enforced until expiry.</Notice>}
        {preview.already_baseline ? <p className="text-ok">{preview.zero_op_verify_note || 'Configuration already matches the baseline.'}</p> : <ChangeList changes={preview.operations} />}
        <p className="text-xs text-muted">Executes exactly these operations (digest <span className="mono">{preview.op_digest}</span>, valid until {preview.expires_at ? new Date(preview.expires_at).toLocaleTimeString() : '—'}).</p>
        <p className="text-xs text-muted">{preview.preserves}</p>
        {preview.terraform_hint && <p className="text-xs text-muted">{preview.terraform_hint}</p>}
      </>}
    </ConfirmDialog>
  )
  return { open, dialog, busy: busy || busyAction === 'reset' }
}
