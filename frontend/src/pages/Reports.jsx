import { ChevronRight, Download, FileJson } from 'lucide-react'
import { Fragment, useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { api } from '../api/client'
import { scenarioNumber, shortTitle } from '../components/scenarios/meta'
import { Button, EmptyState, ErrorState, JsonBlock, LifecycleStatus, PageHeader, ResultBadge, SkeletonRows, StatusDot, cx, fmtTime, humanize, pct } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useApi } from '../hooks/usePolling'

const SECTION_TITLES = {
  scenario: 'Scenario description', run_lifecycle: 'Run lifecycle', environment_baseline: 'Environment baseline', detection_evidence: 'Supporting evidence',
  threat_indicators: 'Threat intelligence', mitre_attack: 'ATT&CK mapping', attack_paths: 'Attack paths', blast_radius: 'Critical asset exposure',
  simulation: 'Strategy comparison', recommendation: 'Recommendation', approval: 'Approval', remediation: 'Selected remediation',
  verification: 'Verification', rollback_reset: 'Rollback and reset', limitations_safety: 'Limitations and safety',
}
const SEV_TONE = { Critical: 'bad', High: 'bad', Medium: 'warn', Low: 'neutral' }

function Table({ head, rows, empty = 'Not available for this run.' }) {
  if (!rows?.length) return <p className="text-xs text-muted italic">{empty}</p>
  return (
    <div className="overflow-x-auto"><table className="w-full text-xs">
      <thead className="text-muted text-left border-b border-line"><tr>{head.map((h) => <th key={h} scope="col" className="py-1.5 pr-4 font-medium whitespace-nowrap">{h}</th>)}</tr></thead>
      <tbody>{rows.map((r, i) => <tr key={i} className="border-b border-line-subtle align-top">{r.map((c, j) => <td key={j} className="py-1.5 pr-4 text-fg2">{c}</td>)}</tr>)}</tbody>
    </table></div>
  )
}

function Facts({ items }) {
  return (
    <dl className="grid grid-cols-[180px_1fr] gap-x-4 gap-y-1.5 text-xs">
      {items.map(([k, v]) => <div key={k} className="contents"><dt className="text-muted">{k}</dt><dd className="text-fg2 min-w-0 break-words">{v ?? '—'}</dd></div>)}
    </dl>
  )
}

const SECTIONS = [['summary', 'Executive summary'], ['scenario', 'Scenario'], ['evidence', 'Threat evidence'], ['findings', 'Critical findings'],
  ['strategies', 'Strategy comparison'], ['remediation', 'Approval and remediation'], ['verification', 'Verification and service impact'],
  ['limitations', 'Limitations and audit'], ['raw', 'Technical (raw JSON)']]

function ReportViewer({ scenarioId, runId, workflowId }) {
  const { contextRevision, notify } = useApp()
  const byWorkflow = !!workflowId
  const [poll, setPoll] = useState(0)
  const rep = useApi((s) => (byWorkflow ? api.workflowReport(workflowId, s) : api.report(scenarioId, runId, s)),
    ['report', workflowId, scenarioId, runId], poll, { refreshKey: contextRevision })
  const [active, setActive] = useState(null)
  const [raw, setRaw] = useState(false)
  const [retrying, setRetrying] = useState(false)
  const r = rep.data
  // Auto-refresh while the workflow is still producing its report (GENERATING_REPORT -> REPORT_READY).
  useEffect(() => { setPoll(byWorkflow && r && r.report_status !== 'READY' ? 2000 : 0) }, [byWorkflow, r?.report_status])
  useEffect(() => { setActive(null); setRaw(false) }, [scenarioId, runId, workflowId])
  const name = byWorkflow ? `aegistwin-${r?.scenario_id || scenarioId}-${workflowId}-rev${r?.revision_no ?? ''}` : `aegistwin-${scenarioId}-${runId}`
  const download = () => {
    const blob = new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = `${name}.json`
    a.click()
    URL.revokeObjectURL(a.href)
  }
  const retry = async () => {
    setRetrying(true)
    try { await api.retryWorkflowReport(workflowId); rep.reload(true) } catch (e) { notify(e.message, 'error') } finally { setRetrying(false) }
  }
  const go = (k) => { setActive(k); if (k === 'raw') setRaw(true); document.getElementById(`rep-${k}`)?.scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' }) }
  if (rep.error) return <ErrorState error={rep.error} title="Report could not be loaded" />
  if (!r) return <SkeletonRows rows={8} />
  if (byWorkflow && r.report_status !== 'READY') {
    return (
      <div className="max-w-3xl" data-testid="report-pending">
        <div className="t-meta">Workflow <span className="mono">{workflowId}</span>{r.run_id ? <> · run <span className="mono">{r.run_id}</span></> : ' · no scenario run (ended before activation)'}</div>
        <h2 className="t-h2 mt-1">{r.report_status === 'FAILED' ? 'Report generation failed' : 'Report is being generated'}</h2>
        <p className="text-xs text-fg2 mt-2">{r.summary_conclusion}</p>
        <p className="text-xs text-muted mt-2">Workflow status <b>{r.workflow?.status}</b> · stage {r.workflow?.stage} · the security outcome is recorded independently of this report.</p>
        {r.report_status === 'FAILED' && <Button className="mt-3" size="sm" loading={retrying} onClick={retry}>Retry report</Button>}
      </div>
    )
  }
  const s = r.sections || {}
  const ver = s.verification?.result
  const serviceResults = Array.isArray(ver?.services)
    ? ver.services
    : Object.entries(ver?.services || {}).map(([id, service]) => ({ ...service, name: service?.name || humanize(id) }))
  const det = s.detection_evidence || {}
  const threat = det.threat_overview || {}
  const blast = s.blast_radius || {}
  const rem = s.remediation
  const appr = s.approval || {}
  const Sec = ({ id, title, children }) => (
    <section id={`rep-${id}`} className="mb-9 scroll-mt-4" aria-labelledby={`h-${id}`}>
      <h3 id={`h-${id}`} className="t-h3 mb-3 pb-1.5 border-b border-line-subtle">{title}</h3>{children}
    </section>
  )
  return (
    <div className="grid lg:grid-cols-[200px_minmax(0,1fr)] gap-8">
      <nav aria-label="Report contents" className="hidden lg:block">
        <div className="sticky top-2 text-xs">
          <div className="t-label mb-2">Contents</div>
          <ol className="space-y-0.5">{SECTIONS.map(([k, t]) => (
            <li key={k}><button type="button" onClick={() => go(k)} className={cx('w-full text-left px-2 h-7 rounded-md truncate', active === k ? 'bg-selected text-fg' : 'text-fg2 hover:bg-hover')}>{t}</button></li>))}</ol>
        </div>
      </nav>
      <article className="min-w-0 max-w-4xl">
        <header className="flex flex-wrap items-start justify-between gap-3 pb-4 mb-6 border-b border-line">
          <div>
            <div className="t-meta">{r.report_type} report{r.workflow_id ? <> · workflow <span className="mono">{r.workflow_id}</span></> : null} · {r.run_id ? <>run <span className="mono">{r.run_id}</span></> : 'no scenario run'}{r.revision_id ? <> · revision <span className="mono">{r.revision_id}</span> (#{r.revision_no})</> : null}</div>
            <h2 className="t-h2 mt-1">{s.scenario?.title}</h2>
            <div className="t-meta mt-1">{r.immutable ? 'Final — frozen when the run was archived' : 'Active run — contents may change'} · generated {fmtTime(r.generated_at)} · digest <span className="mono">{r.content_digest}</span></div>
            {r.freeze_failed && <p className="text-xs text-warn mt-1">{r.warning}</p>}
          </div>
          <div className="flex gap-2">
            <Button size="sm" icon={FileJson} onClick={download}>JSON</Button>
            <a href={byWorkflow ? api.workflowReportHtmlUrl(workflowId) : api.reportHtmlUrl(scenarioId, runId)} className="inline-flex"><Button size="sm" icon={Download}>HTML</Button></a>
          </div>
        </header>
        <Sec id="summary" title="Executive summary">
          {r.workflow && <dl className="grid grid-cols-2 md:grid-cols-4 gap-x-6 gap-y-3 text-xs border-y border-line py-3 mb-3" data-testid="report-workflow-summary">
            <div><dt className="t-meta">Workflow status</dt><dd className="mt-0.5 text-fg2" data-testid="report-workflow-status">{r.workflow.status}</dd></div>
            <div><dt className="t-meta">Outcome</dt><dd className="mt-0.5 text-fg2">{String(r.workflow.outcome || '').replaceAll('_', ' ')}</dd></div>
            <div><dt className="t-meta">Security</dt><dd className="mt-0.5"><ResultBadge status={r.workflow.security_status} /></dd></div>
            <div><dt className="t-meta">Availability</dt><dd className="mt-0.5"><ResultBadge status={r.workflow.availability_status} /></dd></div>
          </dl>}
          {r.workflow?.error_message && <p className="text-xs text-warn mb-2">{r.workflow.error_message}</p>}
          <p className="text-[13px] text-fg2 leading-relaxed mb-3">{r.summary_conclusion || s.limitations_safety?.conclusion}</p>
          <dl className="grid grid-cols-2 md:grid-cols-4 gap-x-6 gap-y-3 text-xs border-y border-line py-3">
            <div><dt className="t-meta">Outcome before archival</dt><dd className="mt-0.5"><LifecycleStatus status={s.run_lifecycle?.outcome_status || s.run_lifecycle?.status} /></dd></div>
            <div><dt className="t-meta">Severity</dt><dd className="mt-0.5 text-fg2">{threat.severity ?? '—'}{threat.severity_score != null ? ` · ${threat.severity_score}` : ''}</dd></div>
            <div><dt className="t-meta">Critical exposure</dt><dd className="mt-0.5 num text-fg2">{blast.reachable?.length ?? '—'} → {ver ? ver.critical_assets_still_reachable?.length : '—'}</dd></div>
            <div><dt className="t-meta">Security / availability</dt><dd className="mt-0.5 flex gap-2">{ver ? <><ResultBadge status={ver.security_objective} /><ResultBadge status={ver.availability_status} /></> : <span className="text-muted">Not verified</span>}</dd></div>
          </dl>
        </Sec>
        <Sec id="scenario" title="Scenario">
          <Facts items={[['Scenario', `${s.scenario?.number} · ${s.scenario?.title}`], ['Description', s.scenario?.description], ['Expected result', s.scenario?.expected_result],
            ['Run', <span key="r" className="mono">{r.run_id}</span>], ['Baseline revision', <span key="b" className="mono">{s.environment_baseline?.baseline_revision}</span>]]} />
        </Sec>
        <Sec id="evidence" title="Threat evidence">
          <Facts items={[['Classification', threat.classification], ['Affected identity', <span key="i" className="mono">{det.affected_identity}</span>],
            ['Observed actors', (det.observed_actors || []).join(', ')], ['Confidence', threat.confidence]]} />
          <div className="mt-3"><Table head={['Rule', 'Category', 'Indicator']} rows={(s.threat_indicators || []).map((i) => [<span key="r" className="mono">{i.rule}</span>, i.category, i.description])} /></div>
          <div className="mt-3"><Table head={['Technique', 'Name', 'Basis']} rows={(s.mitre_attack || []).map((m) => [<span key="t" className="mono">{m.id}</span>, m.name, m.basis])} empty="No ATT&CK technique mapped." /></div>
          <div className="mt-3"><Table head={['Time', 'Operation', 'Actor', 'Outcome', 'Source']} rows={(det.timeline || []).map((t) => [<span key="t" className="mono">{fmtTime(t.time)}</span>, <span key="o" className="mono">{t.service}:{t.event_name}</span>, <span key="a" className="mono">{t.actor}</span>, t.outcome, t.data_source])} /></div>
        </Sec>
        <Sec id="findings" title="Critical findings">
          <Facts items={[['Exposed before (modelled)', (blast.reachable || []).join(', ') || 'none'], ['Unknown authorization', (blast.unknown || []).join(', ') || 'none'],
            ['Remaining after (verified)', ver ? (ver.critical_assets_still_reachable?.join(', ') || 'none') : 'not verified']]} />
          <div className="mt-3"><Table head={['Attack path', 'Status', 'Evidence']} rows={(s.attack_paths || []).map((p) => [p.path.join(' → '), p.status, p.evidence])} /></div>
        </Sec>
        <Sec id="strategies" title="Strategy comparison">
          <Table head={['Strategy', 'Applicable', 'R', 'D', 'S', 'Remaining critical', '']} rows={(s.simulation?.strategies_compared || []).map((x) => [x.strategy, x.applicable ? 'yes' : 'no',
            <span key="r" className="num">{pct(x.risk_reduction)}</span>, <span key="d" className="num">{pct(x.disruption)}</span>, <span key="s" className="num">{x.score == null ? '—' : x.score.toFixed(2)}</span>,
            (x.remaining_critical || []).join(', ') || 'none', x.recommended ? 'Recommended' : ''])} />
          {s.recommendation?.explanation && <p className="text-xs text-fg2 mt-3 leading-relaxed">{s.recommendation.explanation}</p>}
        </Sec>
        <Sec id="remediation" title="Approval and remediation">
          <Facts items={[['Approved by', appr.human_approval?.approved_by], ['Strategy', <span key="s" className="mono">{appr.current?.strategy_id || rem?.strategy_id}</span>],
            ['Operation digest', <span key="d" className="mono">{appr.current?.op_digest}</span>], ['Execution status', rem?.status], ['Mode', rem?.mode],
            ['Completed changes', rem ? (rem.completed_changes || []).length : null], ['Snapshot', <span key="n" className="mono">{rem?.snapshot_reference}</span>], ['Error', rem?.error]]} />
        </Sec>
        <Sec id="verification" title="Verification and service impact">
          {!ver ? <p className="text-xs text-muted italic">Not verified.</p> : <>
            <Facts items={[['Security objective', <ResultBadge key="s" status={ver.security_objective} />], ['Availability', <ResultBadge key="a" status={ver.availability_status} />],
              ['Prediction agreement', ver.prediction_matched], ['Disruption', `predicted ${pct(ver.predicted_disruption)} · actual ${pct(ver.actual_disruption)}`], ['Confidence', ver.verification_confidence]]} />
            <div className="mt-3"><Table head={['Service', 'Status', 'Criticality', 'Detail']} rows={serviceResults.map((x) => [x.name, <ResultBadge key="s" status={x.status} />, x.criticality ?? '—', x.detail])} /></div>
            {ver.note && <p className="t-meta mt-2">{ver.note}</p>}
          </>}
        </Sec>
        <Sec id="limitations" title="Limitations and audit">
          <ul className="list-disc pl-4 text-xs text-fg2 space-y-1 mb-3">{(s.limitations_safety?.limitations || []).map((l, i) => <li key={i}>{l}</li>)}</ul>
          <Facts items={[['Archive reason', s.rollback_reset?.archive_reason], ['Ended', s.rollback_reset?.ended_at], ['Rollback', s.rollback_reset?.rollback ? `at ${s.rollback_reset.rollback.at}` : 'none'],
            ['Downstream sessions', (s.rollback_reset?.downstream_sessions || []).map((x) => `${x.role} (${x.active ? 'valid' : 'expired'})`).join(', ') || 'none'],
            ['Late evidence', r.supplements?.length ? `${r.supplements.length} supplement(s), report unchanged` : 'none']]} />
        </Sec>
        <section id="rep-raw" className="mb-8 scroll-mt-4">
          <button type="button" onClick={() => setRaw(!raw)} aria-expanded={raw} className="t-h3 flex items-center gap-1.5 hover:text-fg2"><ChevronRight size={14} className={raw ? 'rotate-90' : ''} />Technical (raw JSON sections)</button>
          {raw && <div className="mt-3 space-y-3">{(r.section_order || Object.keys(s)).map((k) => <JsonBlock key={k} label={SECTION_TITLES[k] || humanize(k)} value={s[k]} maxHeight={240} />)}</div>}
          {r.supplements?.length > 0 && <div className="mt-3"><JsonBlock label="Append-only supplements (late evidence, rollback)" value={r.supplements} maxHeight={200} /></div>}
        </section>
      </article>
    </div>
  )
}

function WorkflowHistory({ scenarioId, selected, onSelect }) {
  const { contextRevision, openHistoricalRun, activeRunId } = useApp()
  const nav = useNavigate()
  const openRun = (runId) => { openHistoricalRun(scenarioId, runId); nav('/cloud-twin') }
  const h = useApi((s) => api.workflows(scenarioId, s), ['workflows', scenarioId], 0, { refreshKey: contextRevision })
  const runs = useApi((s) => api.history(scenarioId, s), ['history', scenarioId])
  if (!h.data) return <div className="px-4 py-2"><SkeletonRows rows={2} /></div>
  const legacyRuns = (runs.data || []).filter((r) => !r.workflow_id && !h.data.some((w) => w.run_id === r.run_id))
  return (
    <ul className="pl-12 pr-4 pb-2">
      {h.data.map((w) => <li key={w.workflow_id}><button type="button" onClick={() => onSelect({ scenarioId, workflowId: w.workflow_id })} aria-pressed={selected?.workflowId === w.workflow_id}
        className={cx('w-full grid grid-cols-[200px_110px_1fr_auto] items-center gap-3 h-8 px-2 rounded-md text-xs text-left', selected?.workflowId === w.workflow_id ? 'bg-selected' : 'hover:bg-hover')}>
        <span className="mono text-fg2 truncate">{w.workflow_id}</span><span className="mono text-muted">{w.run_id || 'no run'}</span>
        <span className="text-fg2">{w.status} · {String(w.outcome || '').replaceAll('_', ' ').toLowerCase()}</span>
        <span className="text-muted num">{fmtTime(w.created_at)}</span>
      </button>{w.run_id && w.run_id !== activeRunId && <button type="button" className="text-[11px] text-accent hover:underline ml-2" data-testid={`open-run-${w.run_id}`} onClick={() => openRun(w.run_id)}>Open in workspace</button>}</li>)}
      {legacyRuns.map((r) => <li key={r.run_id}><button type="button" onClick={() => onSelect({ scenarioId, runId: r.run_id })} aria-pressed={selected?.runId === r.run_id}
        className={cx('w-full grid grid-cols-[200px_110px_1fr_auto] items-center gap-3 h-8 px-2 rounded-md text-xs text-left', selected?.runId === r.run_id ? 'bg-selected' : 'hover:bg-hover')}>
        <span className="text-muted">pre-workflow run</span><span className="mono text-fg2">{r.run_id}</span><LifecycleStatus status={r.status} />
        <span className="text-muted num">{fmtTime(r.created_at)}</span></button></li>)}
      {!h.data.length && !legacyRuns.length && <li className="text-xs text-muted py-2">No executions yet.</li>}
    </ul>
  )
}

export default function Reports() {
  const { scenarios, workflow, activeWorkflowId } = useApp()
  const [params, setParams] = useSearchParams()
  const linked = params.get('workflow')
  const [sel, setSel] = useState(() => (linked ? { workflowId: linked } : null))
  const [expanded, setExpanded] = useState(() => new Set())
  const [pinned, setPinned] = useState(!!linked)
  // Auto-bind to the active workflow (or the latest one) by workflow_id until the user picks another report;
  // a workflow that was blocked before activation (run_id = null) is reportable too.
  useEffect(() => {
    if (linked) { setSel({ workflowId: linked }); setPinned(true) }
  }, [linked])
  useEffect(() => {
    if (!pinned && workflow?.workflow_id) setSel({ scenarioId: workflow.scenario_id, workflowId: workflow.workflow_id })
  }, [pinned, workflow?.workflow_id, workflow?.scenario_id])
  const choose = (s) => { setSel(s); setPinned(true); if (linked) setParams({}) }
  const toggle = (id) => setExpanded((s) => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n })
  return (
    <div>
      <PageHeader title="Reports" subtitle="One immutable report revision per workflow execution, including blocked, failed, cancelled and timed-out runs.">
        <a href={api.evaluationCsvUrl()} className="text-xs text-fg2 hover:text-fg">Evaluation CSV</a>
      </PageHeader>
      {pinned && workflow?.workflow_id && sel?.workflowId !== workflow.workflow_id && <button type="button" className="text-xs text-accent underline mb-4" onClick={() => { setPinned(false); if (linked) setParams({}) }}>
        {activeWorkflowId ? 'Follow the active workflow report' : 'Open the latest workflow report'}</button>}
      <div className="rounded-lg border border-line bg-panel overflow-x-auto mb-8">
        <table className="w-full text-xs min-w-[760px]">
          <thead className="text-muted text-left border-b border-line-subtle"><tr>
            {['Scenario', 'Latest execution', 'Detection', 'Critical exposure', 'Disruption', 'Verification', ''].map((h) => <th key={h} scope="col" className="py-2 px-4 font-medium">{h}</th>)}
          </tr></thead>
          <tbody>
            {scenarios.map((s) => {
              const sum = s.summary
              const isOpen = expanded.has(s.id)
              return (
                <Fragment key={s.id}>
                  <tr className="border-b border-line-subtle hover:bg-hover/40">
                    <td className="py-2.5 px-4"><button type="button" onClick={() => toggle(s.id)} aria-expanded={isOpen} className="flex items-center gap-2 text-left">
                      <ChevronRight size={13} className={cx('text-muted', isOpen && 'rotate-90')} aria-hidden />
                      <span className="mono text-muted">{scenarioNumber(s)}</span><span className="font-medium text-[13px] text-fg">{shortTitle(s)}</span></button></td>
                    <td className="px-4">{sum ? <><span className="mono text-fg2">{sum.run_id}</span><div className="t-meta">{fmtTime(sum.created_at)}</div></> : <span className="text-muted">No run</span>}</td>
                    <td className="px-4">{sum?.severity ? <StatusDot tone={SEV_TONE[sum.severity] || 'neutral'}>{sum.severity}</StatusDot> : <span className="text-muted">—</span>}</td>
                    <td className="px-4 num">{sum?.critical_before ? <>{sum.critical_before.length} → {sum.critical_after ? <span className={sum.critical_after.length ? 'text-bad' : 'text-fg'}>{sum.critical_after.length}</span> : '—'}</> : <span className="text-muted">—</span>}</td>
                    <td className="px-4 num">{sum?.actual_disruption != null ? pct(sum.actual_disruption) : <span className="text-muted">—</span>}</td>
                    <td className="px-4">{sum?.security_status ? <ResultBadge status={sum.security_status} /> : <span className="text-muted">Not verified</span>}</td>
                    <td className="px-4 text-right"><Button size="sm" variant="ghost" data-testid={`executions-${s.id}`} onClick={() => toggle(s.id)}>{isOpen ? 'Hide executions' : 'Executions'}</Button></td>
                  </tr>
                  {isOpen && <tr className="border-b border-line-subtle bg-bg"><td colSpan={7}><WorkflowHistory scenarioId={s.id} selected={sel} onSelect={choose} /></td></tr>}
                </Fragment>
              )
            })}
          </tbody>
        </table>
      </div>
      {sel?.workflowId ? <ReportViewer workflowId={sel.workflowId} scenarioId={sel.scenarioId} />
        : sel?.runId ? <ReportViewer scenarioId={sel.scenarioId} runId={sel.runId} />
          : <EmptyState title="No report yet">Run a scenario: its workflow report appears here automatically, even if it is blocked before a run is created.</EmptyState>}
    </div>
  )
}
