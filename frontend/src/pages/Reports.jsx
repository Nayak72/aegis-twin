import { ChevronRight, Download, FileJson } from 'lucide-react'
import { Fragment, useEffect, useRef, useState } from 'react'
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

const isPrim = (v) => v === null || ['string', 'number', 'boolean'].includes(typeof v)
const fmtPrim = (v) => (v === null || v === undefined || v === '' ? '—' : typeof v === 'number' && v > 0 && v <= 1 && !Number.isInteger(v) ? v.toFixed(2) : String(v))

// Generic, readable rendering of a report section (tables for record lists, definition lists for objects).
function Value({ value, depth = 0 }) {
  if (isPrim(value) || value === undefined) return <span className={cx(typeof value === 'string' && /[:/]|^[a-z0-9-]{10,}$/.test(value) ? 'mono' : '', 'break-words')}>{fmtPrim(value)}</span>
  if (Array.isArray(value)) {
    if (!value.length) return <span className="text-muted">None</span>
    if (value.every(isPrim)) return <span className="break-words">{value.map(fmtPrim).join(', ')}</span>
    if (value.every((x) => Array.isArray(x) && x.every(isPrim))) return <ul className="space-y-0.5">{value.map((x, i) => <li key={i}>{x.join(' → ')}</li>)}</ul>
    if (value.every((x) => x && typeof x === 'object' && !Array.isArray(x)) && depth < 2) {
      const cols = [...new Set(value.flatMap((x) => Object.keys(x)))].slice(0, 7)
      return (
        <div className="overflow-x-auto"><table className="w-full text-xs">
          <thead className="text-muted text-left border-b border-line"><tr>{cols.map((c) => <th key={c} scope="col" className="py-1.5 pr-4 font-medium whitespace-nowrap">{humanize(c)}</th>)}</tr></thead>
          <tbody>{value.map((row, i) => <tr key={i} className="border-b border-line-subtle align-top">{cols.map((c) => <td key={c} className="py-1.5 pr-4 text-fg2"><Value value={row[c]} depth={depth + 1} /></td>)}</tr>)}</tbody>
        </table></div>
      )
    }
    return <JsonBlock value={value} maxHeight={220} />
  }
  if (depth >= 2) return <JsonBlock value={value} maxHeight={200} />
  const entries = Object.entries(value)
  if (!entries.length) return <span className="text-muted">—</span>
  return (
    <dl className="divide-y divide-line-subtle">
      {entries.map(([k, v]) => (
        <div key={k} className={cx('py-1.5', isPrim(v) || (Array.isArray(v) && v.every(isPrim)) ? 'grid grid-cols-[180px_1fr] gap-3' : 'space-y-1.5')}>
          <dt className="text-muted">{humanize(k)}</dt><dd className="text-fg2 min-w-0"><Value value={v} depth={depth + 1} /></dd>
        </div>
      ))}
    </dl>
  )
}

function ReportViewer({ scenarioId, runId }) {
  const rep = useApi((s) => api.report(scenarioId, runId, s), [scenarioId, runId])
  const [active, setActive] = useState(null)
  const body = useRef(null)
  const r = rep.data
  useEffect(() => setActive(null), [scenarioId, runId])
  const download = () => {
    const blob = new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = `aegistwin-${scenarioId}-${runId}.json`
    a.click()
    URL.revokeObjectURL(a.href)
  }
  const go = (k) => { setActive(k); document.getElementById(`rep-${k}`)?.scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' }) }
  if (rep.error) return <ErrorState error={rep.error} title="Report could not be loaded" />
  if (!r) return <SkeletonRows rows={8} />
  const s = r.sections
  const ver = s.verification?.result
  return (
    <div className="grid lg:grid-cols-[200px_minmax(0,1fr)] gap-8">
      <nav aria-label="Report contents" className="hidden lg:block">
        <div className="sticky top-2 text-xs">
          <div className="t-label mb-2">Contents</div>
          <ol className="space-y-0.5">
            <li><button type="button" onClick={() => go('summary')} className={cx('w-full text-left px-2 h-7 rounded-md', active === 'summary' ? 'bg-selected text-fg' : 'text-fg2 hover:bg-hover')}>Executive summary</button></li>
            {r.section_order.map((k, i) => (
              <li key={k}><button type="button" onClick={() => go(k)} className={cx('w-full text-left px-2 h-7 rounded-md truncate', active === k ? 'bg-selected text-fg' : 'text-fg2 hover:bg-hover')}>
                <span className="num text-muted mr-1.5">{i + 1}</span>{SECTION_TITLES[k] || humanize(k)}</button></li>
            ))}
          </ol>
        </div>
      </nav>
      <article ref={body} className="min-w-0 max-w-4xl">
        <header className="flex flex-wrap items-start justify-between gap-3 pb-4 mb-6 border-b border-line">
          <div>
            <div className="t-meta">{r.report_type} report · run <span className="mono">{r.run_id}</span></div>
            <h2 className="t-h2 mt-1">{s.scenario?.title}</h2>
            <div className="t-meta mt-1">{r.immutable ? 'Final — frozen when the run was archived' : 'Live — the run is still active; contents may change'} · generated {fmtTime(r.generated_at)} · digest <span className="mono">{r.content_digest}</span></div>
          </div>
          <div className="flex gap-2">
            <Button size="sm" icon={FileJson} onClick={download}>JSON</Button>
            <a href={api.reportHtmlUrl(scenarioId, runId)} className="inline-flex"><Button size="sm" icon={Download}>HTML</Button></a>
          </div>
        </header>
        <section id="rep-summary" className="mb-8 scroll-mt-4" aria-labelledby="h-summary">
          <h3 id="h-summary" className="t-h3 mb-2">Executive summary</h3>
          <p className="text-[13px] text-fg2 leading-relaxed mb-3">{s.limitations_safety?.conclusion}</p>
          <dl className="grid grid-cols-2 md:grid-cols-4 gap-x-6 gap-y-3 text-xs border-y border-line py-3">
            <div><dt className="t-meta">Lifecycle</dt><dd className="mt-0.5"><LifecycleStatus status={s.run_lifecycle?.status} /></dd></div>
            <div><dt className="t-meta">Severity</dt><dd className="mt-0.5 text-fg2">{s.detection_evidence?.threat_overview?.severity ?? '—'}</dd></div>
            <div><dt className="t-meta">Critical exposure</dt><dd className="mt-0.5 num text-fg2">{s.blast_radius?.reachable?.length ?? '—'} → {ver ? ver.critical_assets_still_reachable?.length : '—'}</dd></div>
            <div><dt className="t-meta">Verification</dt><dd className="mt-0.5">{ver ? <ResultBadge status={ver.security_objective} /> : <span className="text-muted">Not verified</span>}</dd></div>
          </dl>
        </section>
        {r.section_order.map((k, i) => (
          <section key={k} id={`rep-${k}`} className="mb-8 scroll-mt-4 text-xs" aria-labelledby={`h-${k}`}>
            <h3 id={`h-${k}`} className="t-h3 mb-2"><span className="num text-muted mr-2">{i + 1}</span>{SECTION_TITLES[k] || humanize(k)}</h3>
            <Value value={s[k]} />
          </section>
        ))}
      </article>
    </div>
  )
}

function History({ scenarioId, selected, onSelect }) {
  const h = useApi((s) => api.history(scenarioId, s), [scenarioId])
  if (!h.data) return <div className="px-4 py-2"><SkeletonRows rows={2} /></div>
  return (
    <ul className="pl-12 pr-4 pb-2">{h.data.map((r) => (
      <li key={r.run_id}><button type="button" onClick={() => onSelect({ scenarioId, runId: r.run_id })} aria-pressed={selected?.runId === r.run_id}
        className={cx('w-full grid grid-cols-[110px_1fr_auto] items-center gap-3 h-8 px-2 rounded-md text-xs text-left', selected?.runId === r.run_id ? 'bg-selected' : 'hover:bg-hover')}>
        <span className="mono text-fg2">{r.run_id}</span><LifecycleStatus status={r.status} />
        <span className="text-muted num">{r.active ? 'active · ' : ''}{fmtTime(r.created_at)}</span>
      </button></li>))}</ul>
  )
}

export default function Reports() {
  const { scenarios } = useApp()
  const [sel, setSel] = useState(null)
  const [expanded, setExpanded] = useState(() => new Set())
  const toggle = (id) => setExpanded((s) => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n })
  return (
    <div>
      <PageHeader title="Reports" subtitle="One analytical report per scenario run. Archived runs keep an immutable report.">
        <a href={api.evaluationCsvUrl()} className="text-xs text-fg2 hover:text-fg">Evaluation CSV</a>
      </PageHeader>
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
                    <td className="py-2.5 px-4"><button type="button" onClick={() => toggle(s.id)} aria-expanded={isOpen} disabled={!s.has_history} className="flex items-center gap-2 text-left disabled:cursor-default">
                      <ChevronRight size={13} className={cx('text-muted', isOpen && 'rotate-90', !s.has_history && 'opacity-0')} aria-hidden />
                      <span className="mono text-muted">{scenarioNumber(s)}</span><span className="font-medium text-[13px] text-fg">{shortTitle(s)}</span></button></td>
                    <td className="px-4">{sum ? <><span className="mono text-fg2">{sum.run_id}</span><div className="t-meta">{fmtTime(sum.created_at)}</div></> : <span className="text-muted">Never run</span>}</td>
                    <td className="px-4">{sum?.severity ? <StatusDot tone={SEV_TONE[sum.severity] || 'neutral'}>{sum.severity}</StatusDot> : <span className="text-muted">—</span>}</td>
                    <td className="px-4 num">{sum?.critical_before ? <>{sum.critical_before.length} → {sum.critical_after ? <span className={sum.critical_after.length ? 'text-bad' : 'text-fg'}>{sum.critical_after.length}</span> : '—'}</> : <span className="text-muted">—</span>}</td>
                    <td className="px-4 num">{sum?.actual_disruption != null ? pct(sum.actual_disruption) : <span className="text-muted">—</span>}</td>
                    <td className="px-4">{sum?.security_status ? <ResultBadge status={sum.security_status} /> : <span className="text-muted">Not verified</span>}</td>
                    <td className="px-4 text-right"><Button size="sm" variant="ghost" disabled={!sum} onClick={() => setSel({ scenarioId: s.id, runId: sum.run_id })}>Open report</Button></td>
                  </tr>
                  {isOpen && <tr className="border-b border-line-subtle bg-bg"><td colSpan={7}><History scenarioId={s.id} selected={sel} onSelect={setSel} /></td></tr>}
                </Fragment>
              )
            })}
          </tbody>
        </table>
      </div>
      {sel ? <ReportViewer scenarioId={sel.scenarioId} runId={sel.runId} /> : <EmptyState title="No report open">Open the latest report of a scenario, or expand a scenario to choose an earlier run.</EmptyState>}
    </div>
  )
}
