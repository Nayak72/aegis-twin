import { RotateCcw } from 'lucide-react'
import { useState } from 'react'
import { api } from '../../api/client'
import { useApp } from '../../context/AppContext'
import { resetFeedback } from '../../lib/outcomes'
import { ChangeList, ConfirmDialog, Notice } from '../ui'

// Reset (restore allowlisted baseline + archive active run) — distinct from Rollback.
export function useResetLab() {
  const { notify, bump, status } = useApp()
  const [preview, setPreview] = useState(null)
  const [busy, setBusy] = useState(false)
  const open = async () => {
    setBusy(true)
    try { setPreview(await api.resetPreview({})) } catch (e) { notify(e.message, 'error') } finally { setBusy(false) }
  }
  const confirm = async (name) => {
    setBusy(true)
    try {
      const r = await api.reset({ operation_token: preview.operation_token, approved_by: name, acknowledge: true, reactivate_keys: true })
      const f = resetFeedback(r)
      notify(f.message, f.kind)
      setPreview(null)
      bump()
    } catch (e) { notify(e.message, 'error') } finally { setBusy(false) }
  }
  const fixture = status?.mode === 'fixture'
  const dryRun = !fixture && !!(preview?.dry_run ?? status?.dry_run)
  const dialog = (
    <ConfirmDialog open={!!preview} title="Reset active lab to the approved baseline" confirmLabel={dryRun ? 'Preview dry run (no AWS changes)' : 'Reset lab'}
      danger={!dryRun} busy={busy} icon={RotateCcw} onCancel={() => setPreview(null)} onConfirm={confirm}>
      {preview && <>
        {dryRun && <Notice tone="warn" title="AWS dry run.">AEGIS_DRY_RUN=true: this only previews the reset. No AWS configuration is changed and the active run is not archived.</Notice>}
        <Notice tone={fixture ? 'info' : dryRun ? 'warn' : 'bad'} title={fixture ? 'Fixture lab.' : 'AWS lab.'}>
          Restores baseline policies, removes scenario and containment policies, re-enables designated keys, verifies the baseline and archives the active run. {preview.never_runs}
        </Notice>
        {preview.active_run && <p>Run <span className="mono">{preview.active_run.run_id}</span> ({preview.active_run.scenario_id}) will be archived; its approvals and simulations become invalid.</p>}
        {preview.known_sessions?.length > 0 && <Notice tone="warn" title="Known controlled sessions.">
          {preview.known_sessions.map((k) => `${k.role} session issued to ${k.issued_to} (expires ${k.expires_at || 'unknown'})`).join('; ')}. Deleting local references does not revoke AWS credentials; containment is retained/applied and verified.</Notice>}
        {preview.already_baseline ? <p className="text-ok">Configuration already matches the baseline.</p> : <ChangeList changes={preview.operations} />}
        <p className="text-xs text-muted">Executes exactly these operations (digest <span className="mono">{preview.op_digest}</span>, valid until {preview.expires_at ? new Date(preview.expires_at).toLocaleTimeString() : '—'}). A new role session, a changed lab or a different active run invalidates this approval.
          Verification reports the model and the {status?.mode === 'fixture' ? 'simulated probes' : 'live AWS probes'} separately.</p>
        <p className="text-xs text-muted">{preview.preserves}</p>
        {preview.terraform_hint && <p className="text-xs text-muted">{preview.terraform_hint}</p>}
      </>}
    </ConfirmDialog>
  )
  return { open, dialog, busy }
}
