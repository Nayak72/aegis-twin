import { Check, ChevronsUpDown, Play } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { api } from '../../api/client'
import { useApp } from '../../context/AppContext'
import { Button, ChangeList, ConfirmDialog, LifecycleStatus, Notice, StatusDot, cx } from '../ui'
import { healthLabel, healthTone, runFeedback } from '../../lib/outcomes'
import { scenarioNumber, scenarioServices, shortTitle } from './meta'

// Run / activate is a separate, explicit action: preview -> (approval in AWS mode) -> run.
export function useRunScenario() {
  const { notify, bump, status, selectScenario } = useApp()
  const [preview, setPreview] = useState(null)
  const [busy, setBusy] = useState(false)
  const open = async (id) => {
    setBusy(true)
    try { setPreview({ id, ...(await api.previewScenario(id)) }) } catch (e) { notify(e.message, 'error') } finally { setBusy(false) }
  }
  const fixture = status?.mode === 'fixture'
  const dryRun = !fixture && !!(preview?.dry_run ?? status?.dry_run)
  const blocked = !fixture && !dryRun && (preview?.preconditions || []).some((c) => c.status !== 'PASS')
  const confirm = async (name) => {
    setBusy(true)
    try {
      const body = fixture ? {} : { operation_token: preview.operation_token, approved_by: name, acknowledge: true }
      const r = await api.runScenario(preview.id, body)
      if (r.run_id) selectScenario(preview.id)
      const f = runFeedback(r)
      notify(f.message, f.kind)
      setPreview(null)
      bump()
    } catch (e) { notify(e.message, 'error'); setPreview(null); bump() } finally { setBusy(false) }
  }
  const dialog = (
    <ConfirmDialog open={!!preview} title={`Run scenario ${preview?.scenario ? scenarioNumber(preview.scenario) : ''} · ${preview?.scenario?.title || ''}`}
      confirmLabel={fixture ? 'Run in fixture lab' : dryRun ? 'Preview dry run (no AWS changes)' : 'Run in AWS lab'} icon={Play}
      requireName={!fixture} busy={busy} blocked={blocked} onCancel={() => setPreview(null)} onConfirm={confirm} danger={!fixture && !dryRun}>
      {preview && <>
        <Notice tone={fixture ? 'info' : dryRun ? 'warn' : 'bad'} title={fixture ? 'Fixture mode.' : dryRun ? 'AWS dry run.' : 'AWS live execution.'}>
          {fixture ? 'Changes the simulated lab state only.' : dryRun ? 'AEGIS_DRY_RUN=true: this only previews the operations. No AWS configuration is changed, no activity runs and no scenario run is activated.' : 'This changes real lab configuration in the allowlisted AWS account.'}
        </Notice>
        {preview.preconditions?.length > 0 && <div>
          <div className="t-label mb-1.5">Live preconditions</div>
          <ul className="space-y-1">{preview.preconditions.map((c) => <li key={c.check}><StatusDot tone={healthTone(c)}>{healthLabel(c)} · {c.detail}</StatusDot></li>)}</ul>
          {blocked && <p className="text-xs text-bad mt-1">Activation is blocked until every precondition passes; nothing will be changed.</p>}
        </div>}
        <p>{preview.isolation}</p>
        {preview.known_sessions?.length > 0 && <Notice tone="warn" title="Known controlled sessions.">{preview.known_sessions.length} role session(s) from earlier runs are still valid; restoration keeps them contained until they expire.</Notice>}
        {preview.notes?.map((n, i) => <p key={i} className="text-xs text-muted">{n}</p>)}
        <div><div className="t-label mb-1.5">Baseline restoration</div><ChangeList changes={preview.baseline_restoration} /></div>
        <div><div className="t-label mb-1.5">Scenario setup</div><ChangeList changes={preview.planned_changes} /></div>
        {preview.service_impact && <p className="text-xs text-muted">Legitimate services now: {preview.service_impact.map((x) => `${x.name} ${x.status}`).join(' · ')}.</p>}
        <p className="text-xs text-muted">{preview.warning} {preview.op_digest && <>Plan digest <span className="mono">{preview.op_digest}</span>.</>}</p>
      </>}
    </ConfirmDialog>
  )
  return { open, dialog, busy }
}

export default function ScenarioSelector() {
  const { scenarios, scenarioId, selectScenario, environment } = useApp()
  const [open, setOpen] = useState(false)
  const [hi, setHi] = useState(0)
  const btn = useRef(null)
  const list = useRef(null)
  const current = scenarios.find((s) => s.id === scenarioId)
  useEffect(() => {
    if (!open) return undefined
    setHi(Math.max(0, scenarios.findIndex((s) => s.id === scenarioId)))
    setTimeout(() => list.current?.focus(), 0)
    const close = (e) => { if (!list.current?.contains(e.target) && !btn.current?.contains(e.target)) setOpen(false) }
    document.addEventListener('mousedown', close)
    return () => document.removeEventListener('mousedown', close)
  }, [open, scenarios, scenarioId])
  const choose = (s) => { selectScenario(s.id); setOpen(false); btn.current?.focus() }
  const onKey = (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); setHi((h) => (h + 1) % scenarios.length) }
    if (e.key === 'ArrowUp') { e.preventDefault(); setHi((h) => (h - 1 + scenarios.length) % scenarios.length) }
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); choose(scenarios[hi]) }
    if (e.key === 'Escape' || e.key === 'Tab') { setOpen(false); btn.current?.focus() }
  }
  return (
    <div className="relative min-w-0">
      <button ref={btn} type="button" aria-haspopup="listbox" aria-expanded={open} aria-label={`Scenario: ${current ? shortTitle(current) : 'none'}`}
        onClick={() => setOpen(!open)}
        className="flex items-center gap-2 h-8 pl-2 pr-1.5 rounded-md border border-line bg-panel hover:bg-hover min-w-0 max-w-[320px] transition-colors transition-std">
        <span className="mono text-muted">{scenarioNumber(current)}</span>
        <span className="truncate font-medium">{current ? shortTitle(current) : 'Loading scenarios'}</span>
        {current?.active && <span className="w-1.5 h-1.5 rounded-full bg-accent shrink-0" title="Active in the lab" aria-hidden />}
        <ChevronsUpDown size={13} className="text-muted shrink-0" aria-hidden />
      </button>
      {open && (
        <ul ref={list} role="listbox" tabIndex={-1} aria-label="Scenario" aria-activedescendant={`sc-opt-${hi}`} onKeyDown={onKey}
          className="pop-enter absolute left-0 top-full mt-1.5 z-50 w-[min(420px,calc(100vw-24px))] rounded-lg border border-line bg-raised shadow-2xl p-1 outline-none">
          <li className="t-label px-2.5 pt-1.5 pb-1" role="presentation">Scenario workspaces · viewing does not run anything</li>
          {scenarios.map((s, i) => (
            <li key={s.id} id={`sc-opt-${i}`} role="option" aria-selected={s.id === scenarioId} onMouseEnter={() => setHi(i)} onClick={() => choose(s)}
              className={cx('flex items-start gap-3 rounded-md px-2.5 py-2 cursor-pointer', i === hi && 'bg-hover')}>
              <span className="mono text-muted mt-px">{scenarioNumber(s)}</span>
              <span className="flex-1 min-w-0">
                <span className="flex items-center gap-2"><span className="font-medium truncate">{shortTitle(s)}</span>
                  {s.active && <span className="text-[10px] font-medium text-accent border border-accent-border rounded-sm px-1">ACTIVE IN LAB</span>}</span>
                <span className="block t-meta truncate">{scenarioServices(s, environment).join(' · ')}</span>
              </span>
              <span className="flex items-center gap-2 shrink-0"><LifecycleStatus status={s.status} />{s.id === scenarioId && <Check size={14} className="text-accent" aria-hidden />}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

export function RunScenarioButton({ scenario, variant = 'secondary', size = 'sm' }) {
  const runner = useRunScenario()
  if (!scenario) return null
  return (
    <>
      <Button variant={variant} size={size} icon={Play} loading={runner.busy} onClick={() => runner.open(scenario.id)}
        title="Restores the verified baseline, archives any active run, then runs this scenario">
        {scenario.active ? 'Re-run' : 'Run scenario'}
      </Button>
      {runner.dialog}
    </>
  )
}
