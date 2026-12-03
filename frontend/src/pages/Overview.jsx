import { Activity, AlertTriangle, ArrowRight, Boxes, Crown, Play, ShieldCheck, Users } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api } from '../api/client'
import MetricCard from '../components/MetricCard'
import SeverityBadge from '../components/SeverityBadge'
import { Button, Card, EmptyState, ErrorBox, IncidentStatus, Loading, PageHeader, StatusBadge, fmtClock } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useApi } from '../hooks/usePolling'

const tooltipStyle = { background: '#111827', border: '1px solid #263244', borderRadius: 8, fontSize: 12, color: '#F1F5F9' }

export default function Overview() {
  const { status, tick, bump, notify, setSelectedIncident } = useApp()
  const nav = useNavigate()
  const metrics = useApi(() => api.metrics(), [tick], 5000)
  const incidents = useApi(() => api.incidents(), [tick], 5000)
  const scenarios = useApi(() => api.scenarios(), [])
  const env = useApi(() => api.environment(), [tick])
  const health = useApi(() => api.monitoringHealth(), [tick], 30000)
  const [running, setRunning] = useState(null)
  const m = metrics.data

  const launch = async (sc) => {
    if (status?.mode !== 'fixture') { nav('/threat-intelligence'); return }
    setRunning(sc.id)
    try {
      const r = await api.runScenario(sc.id)
      notify(`Scenario ${sc.number}: ${r.stored} fixture events ingested, ${r.incidents_created.length} incident(s) created`, 'success')
      if (r.incidents_created[0]) setSelectedIncident(r.incidents_created[0])
      bump()
    } catch (e) { notify(e.message, 'error') } finally { setRunning(null) }
  }

  return (
    <div className="space-y-5">
      <PageHeader title="Overview" description="Current state of the isolated AWS lab digital twin, threat alerts and containment activity. Every number is computed by the backend from the current lab state and stored events." />
      <ErrorBox error={metrics.error} />
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <MetricCard label="IAM identities" value={m?.identities} icon={Users} hint="lab users and roles" />
        <MetricCard label="Cloud resources" value={m?.resources} icon={Boxes} hint="S3, DynamoDB, Lambda" />
        <MetricCard label="Critical assets" value={m?.critical_assets} icon={Crown} tone="text-warn" />
        <MetricCard label="Active incidents" value={m?.active_incidents} icon={AlertTriangle} tone={m?.open_unremediated ? 'text-bad' : 'text-fg'}
          hint={m ? `${m.open_unremediated} awaiting containment` : ''} />
      </div>

      <div className="grid lg:grid-cols-3 gap-4">
        <Card title="Event activity" subtitle="Events ingested in the last hour, by minute received and outcome" className="lg:col-span-2">
          {m?.event_activity?.length ? (
            <div className="h-56">
              <ResponsiveContainer>
                <BarChart data={m.event_activity} barCategoryGap={6}>
                  <CartesianGrid stroke="#1E293B" vertical={false} />
                  <XAxis dataKey="minute" stroke="#94A3B8" fontSize={11} tickLine={false} />
                  <YAxis stroke="#94A3B8" fontSize={11} allowDecimals={false} tickLine={false} axisLine={false} />
                  <Tooltip contentStyle={tooltipStyle} cursor={{ fill: '#1E293B' }} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar dataKey="success" name="Success" stackId="a" fill="#22C55E" stroke="#111827" strokeWidth={1} />
                  <Bar dataKey="denied" name="Denied" stackId="a" fill="#EF4444" stroke="#111827" strokeWidth={1} />
                  <Bar dataKey="failure" name="Other failure" stackId="a" fill="#F59E0B" stroke="#111827" strokeWidth={1} radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : <EmptyState icon={Activity} title="No events in the last hour">Launch a scenario below or replay normal activity.</EmptyState>}
        </Card>
        <Card title="Severity distribution" subtitle="All incidents">
          {m ? (
            <div className="space-y-3 pt-2">
              {m.severity_distribution.map((s) => {
                const max = Math.max(1, ...m.severity_distribution.map((x) => x.count))
                return (
                  <div key={s.severity} className="flex items-center gap-3">
                    <div className="w-20"><SeverityBadge severity={s.severity} /></div>
                    <div className="flex-1 h-3 bg-side rounded"><div className="h-3 rounded" style={{ width: `${(s.count / max) * 100}%`, background: { High: '#EF4444', Medium: '#F59E0B', Low: '#06B6D4' }[s.severity] }} /></div>
                    <div className="w-6 text-right text-sm tabular-nums">{s.count}</div>
                  </div>
                )
              })}
              <div className="text-xs text-muted pt-2 space-y-0.5">
                <div>Avg detection latency: {m.avg_detection_latency_seconds ?? 'n/a'} s</div>
                <div>Avg decision latency: {m.avg_decision_latency_seconds ?? 'n/a'} s</div>
                <div>Avg processing latency (measured): {m.avg_processing_latency_ms ?? 'n/a'} ms</div>
                <div>Analyst-reviewed: {m.analyst_feedback?.reviewed ?? 0}{m.analyst_feedback?.precision != null ? ` · precision ${m.analyst_feedback.precision}` : ''}</div>
                {status?.mode === 'fixture' && <div className="text-[11px]">Fixture latencies are synthetic (replayed event times).</div>}
              </div>
            </div>
          ) : <Loading />}
        </Card>
      </div>

      <div className="grid lg:grid-cols-3 gap-4">
        <Card title="Recent threat alerts" className="lg:col-span-2" actions={<Link to="/threat-intelligence" className="text-xs text-accent2 flex items-center gap-1">Incident console <ArrowRight size={12} /></Link>}>
          {incidents.loading && !incidents.data ? <Loading /> : incidents.data?.length ? (
            <ul className="divide-y divide-line">
              {incidents.data.slice(0, 6).map((i) => (
                <li key={i.id} className="py-2 flex items-center gap-3 text-sm">
                  <SeverityBadge severity={i.severity} score={i.severity_score} />
                  <button className="flex-1 text-left hover:text-accent2 truncate" onClick={() => { setSelectedIncident(i.id); nav('/threat-intelligence?tab=incidents') }}>
                    #{i.id} {i.title} <span className="text-muted">· {i.affected_identity}</span>
                  </button>
                  <IncidentStatus status={i.status} />
                </li>
              ))}
            </ul>
          ) : <EmptyState icon={ShieldCheck} title="No incidents detected">Normal activity should not create incidents.</EmptyState>}
        </Card>
        <Card title="Monitoring health">
          {status ? (
            <dl className="text-sm space-y-1.5">
              {[['Source', status.monitoring.source], ['Connected', status.monitoring.connected ? 'yes' : 'no'],
                ['Events ingested (this run)', status.monitoring.events_ingested], ['Total stored events', m?.events_total],
                ['Last event time', fmtClock(status.monitoring.last_event_time)], ['Last received', fmtClock(status.monitoring.last_received_at)],
                ['Last error', status.monitoring.last_error || 'none']].map(([k, v]) => (
                <div key={k} className="flex justify-between gap-3"><dt className="text-muted">{k}</dt><dd className="text-right">{String(v ?? '—')}</dd></div>
              ))}
              <p className="text-[11px] text-muted pt-1">{status.monitoring.note}</p>
              {health.data?.checks?.length > 0 && (
                <ul className="pt-1 space-y-0.5">{health.data.checks.map((c) => (
                  <li key={c.check} className="flex justify-between gap-2 text-xs"><span className="text-muted">{c.check}</span><StatusBadge status={c.status} label={c.detail} /></li>))}
                </ul>
              )}
            </dl>
          ) : <Loading />}
        </Card>
      </div>

      <div className="grid lg:grid-cols-3 gap-4">
        <Card title="Quick scenario launcher" subtitle={status?.mode === 'fixture' ? 'Fixture mode: applies the controlled lab deviation to the simulated state and replays labelled fixture events.' : 'AWS mode: opens the Threat Intelligence page for an approved, lab-only preview.'} className="lg:col-span-2">
          <div className="grid sm:grid-cols-2 gap-2">
            {(scenarios.data || []).map((sc) => (
              <div key={sc.id} className="rounded-lg border border-line bg-side p-3 flex flex-col gap-2">
                <div className="text-sm font-medium">{sc.number}. {sc.title}</div>
                <div className="text-xs text-muted line-clamp-2">{sc.description}</div>
                <Button icon={Play} variant="primary" className="self-start" loading={running === sc.id} onClick={() => launch(sc)}>{status?.mode === 'fixture' ? 'Run scenario' : 'Preview & run on Threat Intelligence'}</Button>
              </div>
            ))}
          </div>
        </Card>
        <Card title="Recent containment actions">
          {m?.recent_actions?.length ? (
            <ul className="text-xs space-y-2">
              {m.recent_actions.map((a) => (
                <li key={a.id} className="border-b border-line/60 pb-1.5">
                  <div className="font-medium text-sm">#{a.incident_id} · {a.strategy}</div>
                  <div className="text-muted">{a.approval_status} / {a.execution_status} · by {a.approved_by}</div>
                </li>
              ))}
            </ul>
          ) : <EmptyState title="No containment actions yet" />}
          <div className="flex gap-2 mt-3">
            <Link to="/cloud-twin"><Button>Cloud twin</Button></Link>
            <Link to="/simulator"><Button>Simulator</Button></Link>
          </div>
        </Card>
      </div>
      {env.data && (
        <Card title="External exposure" subtitle="Critical assets reachable from other AWS accounts or the public through trust, bucket or Lambda policies">
          {env.data.external_exposure.entry_points.length === 0
            ? <p className="text-sm text-ok">No cross-account or public entry points in the current configuration.</p>
            : (<div className="text-sm space-y-1">
                <div>Entry points: {env.data.external_exposure.entry_points.map((e) => e.label).join(', ')}</div>
                <div className={env.data.external_exposure.reachable_critical.length ? 'text-bad' : 'text-ok'}>
                  Critical assets reachable from outside: {env.data.external_exposure.reachable_critical.join(', ') || 'none'}
                  {env.data.external_exposure.unknown_critical.length > 0 && <span className="text-warn"> · unknown: {env.data.external_exposure.unknown_critical.join(', ')}</span>}
                </div>
                {env.data.external_exposure.paths.map((p, i) => <div key={i} className="text-xs text-muted">{p.join(' → ')}</div>)}
              </div>)}
        </Card>
      )}
      {env.data && (
        <Card title="Legitimate application services" subtitle="Dependency status evaluated against the current lab configuration">
          <div className="grid sm:grid-cols-2 gap-3">
            {env.data.services.map((s) => (
              <div key={s.id} className="rounded-lg border border-line bg-side p-3 text-sm">
                <div className="flex justify-between"><span className="font-medium">{s.name}</span><span className={s.status === 'PASS' ? 'text-ok' : 'text-bad'}>{s.status === 'PASS' ? 'operational' : 'broken'}</span></div>
                <div className="text-xs text-muted">criticality weight {s.criticality} · {s.reason}</div>
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  )
}
