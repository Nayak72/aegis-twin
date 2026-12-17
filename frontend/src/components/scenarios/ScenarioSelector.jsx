import { Check, ChevronsUpDown, Play } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { useApp } from '../../context/AppContext'
import { isActive } from '../../lib/workflow'
import { Button, LifecycleStatus, cx } from '../ui'
import { scenarioNumber, scenarioServices, shortTitle } from './meta'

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

// One universal action: start the scenario's workflow (Fixture: immediately; Live Firebase: preview + authorization dialog).
// Disabled while any workflow/reset/rollback owns the lab, or when the server-side eligibility matrix refuses a start.
export function RunScenarioButton({ scenario, variant = 'secondary', size = 'sm', label }) {
  const { startScenario, busyAction, eligibility, workflow, lab, setSignInOpen } = useApp()
  if (!scenario) return null
  const blocker = eligibility?.blockers?.workflow_start
  const needsLogin = blocker === 'operator_session_required'
  const busy = isActive(workflow) || !!busyAction || !lab
  return (
    <Button variant={variant} size={size} icon={Play} loading={busyAction === 'start'} disabled={busy || (!eligibility?.can_start_workflow && !needsLogin)}
      onClick={() => (needsLogin ? setSignInOpen(true) : startScenario(scenario.id))} data-testid={`run-${scenario.id}`}
      title={blocker ? `Unavailable: ${blocker.replaceAll('_', ' ')}` : 'Restores the verified baseline, archives any active run, then runs every stage of this scenario'}>
      {label || (scenario.active ? 'Re-run scenario' : 'Run scenario')}
    </Button>
  )
}
