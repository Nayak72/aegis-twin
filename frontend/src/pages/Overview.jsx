import { ArrowRight } from 'lucide-react'
import { useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api } from '../api/client'
import { scenarioNumber, scenarioServices, shortTitle } from '../components/scenarios/meta'
import { RunScenarioButton } from '../components/scenarios/ScenarioSelector'
import LiveScopeReview from '../components/scenarios/LiveScopeReview'
import { executionMode, healthLabel, healthTone } from '../lib/outcomes'
import { ErrorState, LifecycleStatus, MetricStrip, PageHeader, SectionTitle, SkeletonRows, StatusDot, cx, fmtClock, fmtTime, lifecycleLabel, lifecycleTone } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useApi } from '../hooks/usePolling'

const SEV_TONE = { Critical: 'bad', High: 'bad', Medium: 'warn', Low: 'neutral' }

function ScenarioRow({ s, environment, selected, onOpen, workflowMode, liveMode, startFixtureWorkflow, startRehearsal, workflowBusy, reviewLiveScope, reviewingScope }) {
  const sum = s.summary
  return (
    <li className={cx('group grid grid-cols-[32px_1fr_auto] md:grid-cols-[40px_minmax(0,2.2fr)_minmax(0,1.2fr)_minmax(0,1fr)_150px_auto] items-center gap-x-4 gap-y-1 px-4 py-3 border-b border-line-subtle last:border-0 hover:bg-hover/50 transition-colors transition-std',
      selected && 'bg-selected/40')}>
      <span className="mono text-muted">{scenarioNumber(s)}</span>
      <div className="min-w-0">
        <button type="button" onClick={onOpen} className="font-medium text-fg hover:underline underline-offset-2 text-left truncate max-w-full">{shortTitle(s)}</button>
        <div className="t-meta truncate">{scenarioServices(s, environment).join(' · ')}</div>
      </div>
      <div className="hidden md:block min-w-0 text-xs">
        <div className="mono text-fg2 truncate">{sum?.affected_identity || s.affected_identity}</div>
        <div className="t-meta">{sum?.severity ? <StatusDot tone={SEV_TONE[sum.severity] || 'neutral'}>{sum.severity} · <span className="num">{sum.severity_score}</span></StatusDot> : 'No detection yet'}</div>
      </div>
      <div className="hidden md:block text-xs min-w-0">
        {sum?.critical_before ? <span className="num">{sum.critical_before.length} critical exposed{sum.critical_after ? <> → <span className={sum.critical_after.length ? 'text-bad' : 'text-ok'}>{sum.critical_after.length}</span> verified</> : ''}</span>
          : <span className="text-muted">Targets {s.critical_targets.length}</span>}
      </div>
      <div className="hidden md:block">
        <div className="flex items-center gap-2"><LifecycleStatus status={s.active ? s.status : s.last_completed_status || 'READY'} />
          {s.active && <span className="text-[10px] font-medium text-accent border border-accent-border rounded-sm px-1">LAB</span>}</div>
        <div className="t-meta">{s.workspace_state === 'active' ? 'active run' : s.workspace_state === 'historical' ? 'archived · read-only' : 'never executed'}</div>
      </div>
      <div className="flex items-center gap-1.5 justify-self-end">
        {workflowMode ? <button type="button" disabled={workflowBusy} onClick={() => workflowMode === 'fixture' ? startFixtureWorkflow(s.id) : startRehearsal(s.id)}
          className="text-xs text-accent hover:underline disabled:opacity-50 disabled:no-underline">{workflowMode === 'fixture' ? 'Run full fixture scenario' : 'Run AWS rehearsal'}</button>
          : liveMode ? <><button type="button" disabled={reviewingScope} onClick={() => reviewLiveScope(s)} className="text-xs text-accent hover:underline disabled:opacity-50">Review activation scope</button><RunScenarioButton scenario={s} variant="ghost" /></> : null}
        <button type="button" onClick={onOpen} aria-label={`Open ${shortTitle(s)} workspace`} className="w-7 h-7 inline-flex items-center justify-center rounded-md text-muted hover:text-fg hover:bg-hover"><ArrowRight size={15} /></button>
      </div>
      <div className="col-start-2 col-span-2 md:hidden flex items-center gap-2"><LifecycleStatus status={s.active ? s.status : s.last_completed_status || 'READY'} />
        <span className="t-meta">{s.workspace_state === 'historical' ? 'archived' : s.workspace_state === 'active' ? 'active' : ''}</span></div>
    </li>
  )
}

export default function Overview() {
  const { scenarios, registryError, selectScenario, scenarioId, environment, status, activeRun, workflow, workflowMode, workflowReady, startingWorkflow, startFixtureWorkflow, startRehearsal } = useApp()
  const nav = useNavigate()
  const [scopeReview, setScopeReview] = useState(null)
  const scopeRequest = useRef(0)
  const health = useApi((s) => api.monitoringHealth(s), ['health'], 30000)
  const activeSc = activeRun && scenarios.find((s) => s.id === activeRun.scenario_id)
  const mon = status?.monitoring
  const metrics = [
    { label: 'Scenarios', value: scenarios.length || '—' },
    { label: 'Active in lab', value: activeSc ? scenarioNumber(activeSc) : 'None', hint: activeSc ? shortTitle(activeSc) : 'Lab at baseline or unverified' },
    { label: 'IAM identities', value: environment?.summary?.identities ?? '—' },
    { label: 'Critical resources', value: environment?.summary?.critical_assets?.length ?? '—' },
    { label: 'Monitoring', value: !status ? '—' : mon?.connected ? 'Connected' : 'Down', tone: !status ? undefined : mon?.connected ? undefined : 'warn',
      hint: mon ? `${mon.source} · ${mon.events_ingested ?? 0} events` : undefined },
  ]
  const activity = useMemo(() => scenarios.flatMap((s) => Object.entries(s.last_run?.stage_times || {}).map(([stage, at]) => ({ s, stage, at, run: s.last_run.run_id })))
    .sort((a, b) => String(b.at).localeCompare(String(a.at))).slice(0, 12), [scenarios])
  const open = (id) => { selectScenario(id); nav('/cloud-twin') }
  const reviewLiveScope = async (scenario) => {
    const request = ++scopeRequest.current
    setScopeReview({ scenarioId: scenario.id, name: shortTitle(scenario), loading: true })
    try {
      const scope = await api.previewLiveScope(scenario.id)
      if (scopeRequest.current === request) setScopeReview({ scenarioId: scenario.id, name: shortTitle(scenario), scope })
    } catch (error) {
      if (scopeRequest.current === request) setScopeReview({ scenarioId: scenario.id, name: shortTitle(scenario), error })
    }
  }
  return (
    <div>
      <PageHeader title="Overview" subtitle="Cloud security experiments and containment workspaces">
        {activeSc ? <StatusDot tone="accent">Lab running {scenarioNumber(activeSc)} · {shortTitle(activeSc)}</StatusDot> : <StatusDot tone="off">No active scenario</StatusDot>}
      </PageHeader>
      <MetricStrip items={metrics} className="mb-8" />
      <ErrorState error={registryError} title="Scenario registry unavailable" />
      <section aria-labelledby="sc-title" className="mb-8">
        <SectionTitle meta={`${scenarios.length} workspaces`}><span id="sc-title">Security scenarios</span></SectionTitle>
        {status?.mode === 'fixture' && <p className="text-xs text-muted mb-3">Fixture execution restores the simulated baseline, runs the selected scenario, applies the recommended eligible simulated containment and verifies the result. No AWS resources are changed.</p>}
        {workflowMode === 'aws_rehearsal' && <p className="text-xs text-muted mb-3">AWS rehearsal copies discovered lab configuration, uses synthetic evidence and models containment and service effects. It makes no AWS configuration changes or scenario API calls. The selected rehearsal appears across the workspace; other scenarios show their live or historical runs.</p>}
        <div className="rounded-lg border border-line bg-panel">
          <div className="hidden md:grid grid-cols-[40px_minmax(0,2.2fr)_minmax(0,1.2fr)_minmax(0,1fr)_150px_auto] gap-x-4 px-4 h-8 items-center t-label border-b border-line-subtle">
            <span>#</span><span>Scenario</span><span>Identity · severity</span><span>Critical exposure</span><span>Status</span><span className="w-7" />
          </div>
          {!scenarios.length ? <div className="p-4"><SkeletonRows rows={4} /></div> : (
            <ul>{scenarios.map((s) => <ScenarioRow key={s.id} s={s} environment={environment} selected={s.id === scenarioId} onOpen={() => open(s.id)}
              workflowMode={workflowMode} liveMode={status?.mode === 'aws' && status?.dry_run === false} startFixtureWorkflow={startFixtureWorkflow} startRehearsal={startRehearsal} workflowBusy={!workflowReady || startingWorkflow || workflow?.status === 'RUNNING'} reviewLiveScope={reviewLiveScope} reviewingScope={scopeReview?.loading} />)}</ul>
          )}
        </div>
        {status?.mode === 'aws' && status?.dry_run === false && scopeReview && <LiveScopeReview scenarioName={scopeReview.name} scope={scopeReview.scope} loading={scopeReview.loading} error={scopeReview.error} />}
      </section>
      <div className="grid lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)] gap-8">
        <section aria-labelledby="act-title">
          <SectionTitle><span id="act-title">Recent activity</span></SectionTitle>
          {!activity.length ? <p className="text-xs text-muted">No scenario has been run yet.</p> : (
            <ol className="border-l border-line ml-1.5">
              {activity.map((a, i) => (
                <li key={i} className="relative pl-4 pb-3 last:pb-0">
                  <span className={cx('absolute -left-[4px] top-1.5 w-[7px] h-[7px] rounded-full border border-bg', { ok: 'bg-ok', bad: 'bg-bad', warn: 'bg-warn', info: 'bg-info', accent: 'bg-accent', neutral: 'bg-muted', off: 'bg-disabled' }[lifecycleTone(a.stage)])} aria-hidden />
                  <div className="flex flex-wrap items-baseline gap-x-2 text-xs">
                    <span className="mono text-muted num" title={fmtTime(a.at)}>{fmtClock(a.at)}</span>
                    <span className="text-fg">{lifecycleLabel(a.stage)}</span>
                    <span className="text-muted">· {scenarioNumber(a.s)} {shortTitle(a.s)} · run <span className="mono">{a.run}</span></span>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </section>
        <section aria-labelledby="env-title">
          <SectionTitle><span id="env-title">Environment health</span></SectionTitle>
          <dl className="text-xs divide-y divide-line-subtle border-y border-line-subtle">
            {[
              ['Mode', status ? <StatusDot key="m" tone={executionMode(status).tone}>{executionMode(status).label}</StatusDot> : '—'],
              ['AWS connection', status ? (status.aws_connection === 'not_applicable' ? <span className="text-muted">Not used in fixture mode</span> : <StatusDot tone={status.aws_connection === 'connected' ? 'ok' : 'bad'}>{status.aws_connection}</StatusDot>) : '—'],
              ['Event pipeline', mon ? <StatusDot tone={mon.connected ? 'ok' : 'warn'}>{mon.source}{mon.connected ? '' : ' · down'}</StatusDot> : '—'],
              ['Last event', mon?.last_event_time ? <span className="mono">{fmtTime(mon.last_event_time)}</span> : <span className="text-muted">None received</span>],
              ['Last discovery', status?.last_discovery ? <span className="mono">{fmtTime(status.last_discovery)}</span> : <span className="text-muted">Never</span>],
              ...([...(health.data?.checks || []), ...(health.data?.identity_checks || [])].map((c) => [c.name || c.check, <StatusDot key="x" tone={healthTone(c)}>{healthLabel(c)}{c.detail || c.message ? ` · ${c.detail || c.message}` : ''}</StatusDot>])),
            ].map(([k, v]) => <div key={k} className="grid grid-cols-[130px_1fr] gap-3 py-2"><dt className="text-muted">{k}</dt><dd className="text-fg2 min-w-0">{v}</dd></div>)}
          </dl>
          {health.data?.note && <p className="t-meta mt-2">{health.data.note}</p>}
          {mon?.last_error && <p className="text-xs text-bad mt-2">{mon.last_error}</p>}
        </section>
      </div>
    </div>
  )
}
