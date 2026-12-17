import { ChevronRight, ExternalLink } from 'lucide-react'
import { useMemo, useState } from 'react'
import { api } from '../api/client'
import EvidenceTimeline from '../components/intelligence/EvidenceTimeline'
import LiveEvidenceReadiness from '../components/intelligence/LiveEvidenceReadiness'
import LiveEvidenceObservation from '../components/intelligence/LiveEvidenceObservation'
import { scenarioNumber, scenarioServices, shortTitle } from '../components/scenarios/meta'
import { WorkspaceGate, useScenario } from '../components/scenarios/workspace'
import { healthLabel, healthTone } from '../lib/outcomes'
import { DataSource, EmptyState, ErrorState, LifecycleStatus, Mono, SkeletonRows, StatusDot, Tabs, Tag, cx, fmtTime } from '../components/ui'
import { useApi } from '../hooks/usePolling'

const SEV_TONE = { Critical: 'bad', High: 'bad', Medium: 'warn', Low: 'neutral' }

function Th({ children, className }) { return <th scope="col" className={cx('py-2 pr-4 font-medium text-left', className)}>{children}</th> }

export default function ThreatIntelligence() {
  const { scenario, scenarioId, workspace, runId, status, environment } = useScenario()
  const ev = useApi((s) => api.evidence(scenarioId, runId, s), [scenarioId, runId], 6000, { enabled: !!scenarioId })
  const liveEvidence = useApi((s) => api.liveEvidenceReadiness(scenarioId, ev.data.run_id, s),
    [scenarioId, ev.data?.run_id], 6000,
    { enabled: status?.mode === 'firebase' && !!ev.data?.run_id && !ev.data.historical })
  const rules = useApi((s) => api.threatRules(s), ['rules'])
  const health = useApi((s) => api.monitoringHealth(s), ['health'], 20000)
  const [tab, setTab] = useState('evidence')
  const [showUnclassified, setShowUnclassified] = useState(false)
  const inc = ev.data?.incident
  const draft = inc?.evidence
  const related = useMemo(() => new Set(draft?.supporting_event_ids || []), [draft])
  const triggered = useMemo(() => {
    const byRule = {}
    for (const e of draft?.evidence || []) (byRule[e.rule] ||= []).push(e)
    return byRule
  }, [draft])
  const ruleDefs = rules.data?.rules?.rules || []
  const weights = rules.data?.rules?.evidence_weights || {}
  const mon = status?.monitoring
  const indicators = draft?.evidence || []

  return (
    <div>
      <div className="flex flex-wrap items-end justify-between gap-3 mb-5">
        <div className="min-w-0">
          <div className="t-meta mb-1">Scenario {scenarioNumber(scenario)} · {shortTitle(scenario)}</div>
          <h1 className="t-title">Threat Intelligence</h1>
        </div>
        <LifecycleStatus status={workspace?.status} />
      </div>
      <ErrorState error={ev.error} title="Evidence request failed" stale={!!ev.data} />
      {status?.mode === 'firebase' && ev.data?.run_id && !ev.data.historical && <LiveEvidenceReadiness result={liveEvidence.data} error={liveEvidence.error} stale={liveEvidence.stale} />}
      {status?.mode === 'firebase' && status?.dry_run === false && ev.data?.run_id && !ev.data.historical && <LiveEvidenceObservation key={`${scenarioId}:${ev.data.run_id}`} scenarioId={scenarioId} runId={ev.data.run_id} />}
      <WorkspaceGate what="detection evidence">
        {ev.loading && !ev.data ? <SkeletonRows rows={5} /> : !inc ? (
          <EmptyState title="No threat evidence has been received">
            Nothing is attributed to run <span className="mono">{runId}</span> yet. {status?.mode === 'firebase' ? 'Live evidence is captured directly from Firebase cloud responses, local Document Service checks, and admin entitlement updates.' : 'Fixture runs replay their recorded events immediately.'}
          </EmptyState>
        ) : (
          <>
            {/* Header facts */}
            <dl className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-x-6 gap-y-3 border-y border-line py-3 mb-5 text-xs">
              {[
                ['Affected identity', <Mono key="i" copy>{inc.affected_identity}</Mono>],
                ['Severity', <StatusDot key="s" tone={SEV_TONE[inc.severity] || 'neutral'}>{inc.severity} · <span className="num">{inc.severity_score}</span></StatusDot>],
                ['Confidence', draft.confidence ?? '—'],
                ['Classification', draft.classification],
                ['Supporting events', <span key="n" className="num">{related.size}</span>],
                ['Detected', <span key="d" className="mono">{fmtTime(inc.detected_at)}</span>],
              ].map(([k, v]) => <div key={k} className="min-w-0"><dt className="t-meta">{k}</dt><dd className="mt-0.5 text-fg2 truncate">{v}</dd></div>)}
            </dl>

            {/* Overview: facts only, from the detection draft */}
            <section className="mb-6 max-w-4xl" aria-labelledby="ti-overview">
              <h2 id="ti-overview" className="t-h3 mb-1.5">{inc.title}</h2>
              <ul className="text-[13px] text-fg2 space-y-1 list-disc pl-4 marker:text-disabled">
                <li>Identity <span className="mono">{inc.affected_identity}</span>; observed actors {draft.observed_actors?.map((a) => <span key={a} className="mono">{a} </span>)}</li>
                <li>Services involved: {scenarioServices(scenario, environment).join(', ')}; related resources {draft.target_resources?.length ? draft.target_resources.map((r) => <span key={r} className="mono">{r} </span>) : '—'}</li>
                {draft.observed_critical_access?.length > 0 && <li>Critical assets accessed in evidence: {draft.observed_critical_access.map((r) => <span key={r} className="mono text-bad">{r} </span>)}</li>}
                <li>Evidence sources (from event metadata): {[...new Set(ev.data.events.map((e) => e.data_source))].map((src) => <span key={src} className="mr-2 inline-flex"><DataSource source={src} /></span>)}
                  — reachability beyond the evidence is modelled on the Analysis page, not proven.</li>
                {inc.aggregated_incidents > 1 && <li>The threat context aggregates {inc.aggregated_incidents} detections of this identity in the run (follow-up evidence included).</li>}
                {ev.data.late_evidence?.length > 0 && <li>{ev.data.late_evidence.length} late evidence batch(es) arrived after archival; recorded as supplements.</li>}
                {ev.data.related_incidents.length > 0 && <li>{ev.data.related_incidents.length} follow-up detection(s) are attached to this run as evidence only.</li>}
              </ul>
              {draft.note && <p className="t-meta mt-2">{draft.note}</p>}
            </section>

            <Tabs label="Intelligence" value={tab} onChange={setTab} className="mb-4" tabs={[
              { value: 'evidence', label: 'Evidence', count: ev.data.events.length },
              { value: 'indicators', label: 'Indicators', count: indicators.length },
              { value: 'rules', label: 'Detection rules', count: Object.keys(triggered).length },
              { value: 'mitre', label: 'ATT&CK mapping', count: inc.mitre?.length || 0 },
            ]} />

            <div className="fade-enter" key={tab}>
              {tab === 'evidence' && <EvidenceTimeline events={ev.data.events} related={related} empty="No events attributed to this run." />}
              {tab === 'indicators' && (indicators.length ? (
                <div className="overflow-x-auto"><table className="w-full text-xs">
                  <thead className="text-muted border-b border-line"><tr><Th>Rule</Th><Th>Indicator</Th><Th>Type</Th><Th>Supporting event</Th><Th>First observed</Th><Th>Relevance</Th></tr></thead>
                  <tbody>{indicators.map((e, i) => (
                    <tr key={i} className="border-b border-line-subtle align-top">
                      <td className="py-2 pr-4 mono">{e.rule}</td>
                      <td className="py-2 pr-4 text-fg2 max-w-[420px]">{e.description}</td>
                      <td className="py-2 pr-4 text-muted">{e.category}</td>
                      <td className="py-2 pr-4 mono text-muted max-w-[200px] truncate" title={e.event_id}>{e.event_id || '—'}</td>
                      <td className="py-2 pr-4 mono text-muted whitespace-nowrap">{e.time ? fmtTime(e.time) : '—'}</td>
                      <td className="py-2 pr-4">{e.authorized_actor ? <StatusDot tone="neutral">Authorized actor</StatusDot> : e.category === 'known_bad_indicator' ? <StatusDot tone="bad">Known-bad match</StatusDot> : <StatusDot tone="warn">Suspicious, unconfirmed</StatusDot>}</td>
                    </tr>))}</tbody>
                </table></div>
              ) : <EmptyState title="No indicators" compact />)}
              {tab === 'rules' && (
                <div className="overflow-x-auto"><table className="w-full text-xs">
                  <thead className="text-muted border-b border-line"><tr><Th>Rule</Th><Th>Name</Th><Th className="hidden lg:table-cell">Condition</Th><Th>Triggered</Th><Th>Weight</Th></tr></thead>
                  <tbody>{ruleDefs.map((r) => {
                    const hits = triggered[r.id] || []
                    return (
                      <tr key={r.id} className={cx('border-b border-line-subtle align-top', !hits.length && 'text-muted')}>
                        <td className="py-2 pr-4 mono">{r.id}</td>
                        <td className="py-2 pr-4 font-medium text-fg2">{r.name}</td>
                        <td className="py-2 pr-4 hidden lg:table-cell max-w-[480px]">{r.description}</td>
                        <td className="py-2 pr-4">{hits.length ? <StatusDot tone="bad">{hits.length} item{hits.length > 1 ? 's' : ''}</StatusDot> : 'No'}</td>
                        <td className="py-2 pr-4 num">{weights[r.evidence] ?? '—'}</td>
                      </tr>
                    )
                  })}</tbody>
                </table></div>
              )}
              {tab === 'mitre' && (inc.mitre?.length ? (
                <ul className="divide-y divide-line-subtle border-y border-line-subtle">{inc.mitre.map((m) => (
                  <li key={m.id} className="grid md:grid-cols-[110px_1fr] gap-x-4 gap-y-1 py-3 text-xs">
                    <span className="mono text-fg">{m.id}</span>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2"><span className="font-medium text-[13px]">{m.name}</span><Tag>{m.basis}</Tag>
                        {m.url && <a href={m.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-muted hover:text-fg">ATT&CK <ExternalLink size={11} /></a>}</div>
                      <div className="t-meta mt-0.5">{m.tactics?.join(' · ')}</div>
                      <p className="text-fg2 mt-1">{m.justification}</p>
                    </div>
                  </li>))}</ul>
              ) : <EmptyState title="No technique mapped" compact />)}
            </div>
          </>
        )}
      </WorkspaceGate>

      <div className="grid lg:grid-cols-2 gap-8 mt-8">
        <section aria-labelledby="mon-title">
          <h2 id="mon-title" className="t-h3 mb-2">Monitoring</h2>
          <dl className="text-xs divide-y divide-line-subtle border-y border-line-subtle">
            {[
              ['Source', mon ? <StatusDot tone={mon.connected ? 'ok' : 'warn'}>{mon.source}</StatusDot> : '—'],
              ['Delivery', status?.mode === 'fixture' ? <DataSource source="fixture" /> : 'Firebase cloud responses & local Document Service instrumentation (not Cloud Audit Logs)'],
              ['Last event', mon?.last_event_time ? <span className="mono">{fmtTime(mon.last_event_time)}</span> : 'None'],
              ['Last processed', mon?.last_received_at ? <span className="mono">{fmtTime(mon.last_received_at)}</span> : 'None'],
              ['Events ingested', <span key="n" className="num">{mon?.events_ingested ?? 0}</span>],
              ...([...(health.data?.checks || []), ...(health.data?.identity_checks || [])].map((c) => [c.name || c.check, <StatusDot key="c" tone={healthTone(c)}>{healthLabel(c)}{c.detail || c.message ? ` · ${c.detail || c.message}` : ''}</StatusDot>])),
            ].map(([k, v]) => <div key={k} className="grid grid-cols-[130px_1fr] gap-3 py-2"><dt className="text-muted">{k}</dt><dd className="text-fg2 min-w-0">{v}</dd></div>)}
          </dl>
          {mon?.note && <p className="t-meta mt-2">{mon.note}</p>}
        </section>
        <section aria-labelledby="unc-title">
          <button type="button" onClick={() => setShowUnclassified(!showUnclassified)} aria-expanded={showUnclassified} className="flex items-center gap-1.5 t-h3 mb-2 hover:text-fg2">
            <ChevronRight size={14} className={showUnclassified ? 'rotate-90' : ''} aria-hidden /><span id="unc-title">Unclassified activity</span>
            <span className="t-meta num">{ev.data?.unclassified_events?.length ?? 0}</span>
          </button>
          <p className="t-meta mb-2">Events not reliably attributable to a scenario run (ambiguous or outside any run). Kept for audit; they never create a workspace.</p>
          {ev.data?.unattributed_detections?.length > 0 && (
            <div className="mb-3 text-xs">
              <div className="t-label mb-1">Detections without a scenario run</div>
              <ul className="divide-y divide-line-subtle border-y border-line-subtle">{ev.data.unattributed_detections.map((d) => (
                <li key={d.id} className="py-1.5 flex flex-wrap gap-x-3"><StatusDot tone={SEV_TONE[d.severity] || 'neutral'}>{d.severity}</StatusDot><span className="text-fg2">{d.title}</span>
                  <span className="mono text-muted">{d.affected_identity}</span><span className="t-meta">{d.event_count} events · {d.data_sources?.join(', ')}</span></li>))}</ul>
            </div>
          )}
          {showUnclassified && <EvidenceTimeline events={ev.data?.unclassified_events || []} empty="No unclassified events." pageSize={25} />}
        </section>
      </div>
    </div>
  )
}
