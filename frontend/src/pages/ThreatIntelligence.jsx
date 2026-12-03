import { ArrowRight, Eye, FlaskConical, ListFilter, Play, RotateCcw } from 'lucide-react'
import { useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { api } from '../api/client'
import EventTable from '../components/EventTable'
import { incidentLabel } from '../components/IncidentPicker'
import SeverityBadge from '../components/SeverityBadge'
import { Button, Card, ChangeList, ConfirmDialog, EmptyState, ErrorBox, IncidentStatus, Loading, PageHeader, Pill, SourceBadge, fmtTime } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useApi } from '../hooks/usePolling'

const SERVICES = ['', 's3', 'dynamodb', 'lambda', 'iam', 'sts']

export default function ThreatIntelligence() {
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') || 'incidents'
  const { status, tick, bump, notify, selectedIncident, setSelectedIncident } = useApp()
  const [filters, setFilters] = useState({ service: '', outcome: '', data_source: '', severity: '', status: '' })
  const events = useApi(() => api.events({ limit: 200, service: filters.service, outcome: filters.outcome, data_source: filters.data_source }),
    [tick, filters.service, filters.outcome, filters.data_source], 4000)
  const incidents = useApi(() => api.incidents({ severity: filters.severity, status: filters.status }), [tick, filters.severity, filters.status], 4000)
  const scenarios = useApi(() => api.scenarios(), [])
  const [preview, setPreview] = useState(null)
  const [busy, setBusy] = useState(null)
  const [showClosed, setShowClosed] = useState(false)

  const setF = (k) => (e) => setFilters((f) => ({ ...f, [k]: e.target.value }))
  const fixture = status?.mode === 'fixture'

  const doPreview = async (sc) => {
    setBusy(sc.id)
    try { setPreview(await api.previewScenario(sc.id)) } catch (e) { notify(e.message, 'error') } finally { setBusy(null) }
  }
  const doRun = async (approver) => {
    const sc = preview.scenario
    setBusy('run')
    try {
      const r = await api.runScenario(sc.id, fixture ? {} : { operation_token: preview.operation_token, approved_by: approver, acknowledge: true })
      if (r.status === 'DRY_RUN') notify('Dry-run: no AWS changes were made. Set AEGIS_DRY_RUN=false for a live lab run.', 'warn')
      else if (fixture) notify(`Scenario ${sc.number}: ${r.stored} fixture events, ${r.incidents_created.length} incident(s) created`, 'success')
      else notify('Scenario executed in the AWS lab. Events arrive via CloudTrail → EventBridge → SQS within minutes.', 'success')
      if (r.incidents_created?.[0]) { setSelectedIncident(r.incidents_created[0]); setParams({ tab: 'incidents' }) }
      setPreview(null)
      bump()
    } catch (e) { notify(e.message, 'error') } finally { setBusy(null) }
  }
  const replay = async (dataset) => {
    setBusy(dataset)
    try {
      const r = await api.replay(dataset)
      notify(`Replayed ${dataset}: ${r.stored} events (${r.data_source}), ${r.incidents_created.length} incident(s) created`, r.incidents_created.length ? 'warn' : 'success')
      bump()
    } catch (e) { notify(e.message, 'error') } finally { setBusy(null) }
  }

  return (
    <div className="space-y-4">
      <PageHeader title="Threat Intelligence" description="Collection → processing → analysis → dissemination. CloudTrail-format events are normalized, deduplicated and evaluated by six deterministic rules, correlated per identity, scored and mapped to MITRE ATT&CK.">
        <details className="relative">
          <summary className="cursor-pointer list-none rounded-lg border border-line bg-side px-3 py-1.5 text-sm text-muted hover:text-fg">Demo fallback ▾</summary>
          <div className="absolute right-0 z-30 mt-1 w-80 rounded-lg border border-line bg-card p-3 text-xs space-y-2 shadow-xl">
            <p className="text-muted">Replay recorded events only (no configuration change), labelled <b>{fixture ? 'fixture' : 'replay'}</b>. {fixture ? '' : 'Use only if live CloudTrail delivery is delayed during a demo – it does not change AWS.'}</p>
            <div className="flex flex-wrap gap-1.5">
              {[['normal', 'Normal baseline'], ...(scenarios.data || []).map((s) => [`scenario_${s.number}`, `Scenario ${s.number}`])].map(([k, l]) => (
                <Button key={k} className="!px-2 !py-1 !text-xs" icon={RotateCcw} loading={busy === k} onClick={() => replay(k)}>{l}</Button>))}
            </div>
          </div>
        </details>
      </PageHeader>

      <Card title="Controlled incident scenarios" subtitle={fixture ? 'Fixture mode – changes only the simulated lab state; events are labelled FIXTURE.' : 'AWS mode – preview shows the exact lab-only changes; execution requires approval and is blocked while dry-run is enabled.'}>
        <div className="grid md:grid-cols-2 xl:grid-cols-4 gap-3">
          {(scenarios.data || []).map((sc) => (
            <div key={sc.id} className="rounded-lg border border-line bg-side p-3 flex flex-col gap-2">
              <div className="flex items-center justify-between"><Pill>Scenario {sc.number}</Pill><Pill>{sc.affected_identity}</Pill></div>
              <div className="text-sm font-medium">{sc.title}</div>
              <p className="text-xs text-muted flex-1">{sc.description}</p>
              <p className="text-[11px] text-muted">Critical targets: {sc.critical_targets.join(', ')}</p>
              <div className="flex gap-2">
                <Button icon={Eye} loading={busy === sc.id} onClick={() => doPreview(sc)}>Preview & run</Button>
              </div>
            </div>
          ))}
        </div>
      </Card>

      <div className="flex gap-1 border-b border-line">
        {[['incidents', 'Detected incidents'], ['events', 'Live security events']].map(([k, l]) => (
          <button key={k} onClick={() => setParams({ tab: k })} className={`px-4 py-2 text-sm border-b-2 -mb-px ${tab === k ? 'border-accent text-fg' : 'border-transparent text-muted hover:text-fg'}`}>{l}</button>
        ))}
      </div>

      <div className="flex flex-wrap gap-2 items-center text-xs">
        <ListFilter size={14} className="text-muted" />
        {tab === 'events' ? (<>
          <Sel value={filters.service} onChange={setF('service')} options={SERVICES} label="AWS service" />
          <Sel value={filters.outcome} onChange={setF('outcome')} options={['', 'success', 'denied', 'failure']} label="Outcome" />
          <Sel value={filters.data_source} onChange={setF('data_source')} options={['', 'fixture', 'replay', 'live']} label="Data source" />
        </>) : (<>
          <Sel value={filters.severity} onChange={setF('severity')} options={['', 'High', 'Medium', 'Low']} label="Severity" />
          <Sel value={filters.status} onChange={setF('status')} options={['', 'DETECTED', 'ANALYZED', 'SIMULATED', 'APPROVED', 'EXECUTED', 'VERIFIED', 'PARTIALLY_CONTAINED', 'FAILED', 'ROLLED_BACK', 'CLOSED']} label="Status" />
        </>)}
      </div>

      {tab === 'events' ? (
        <Card title={`Security events (${events.data?.total ?? 0})`} subtitle="Newest first · polled every 4 s">
          <ErrorBox error={events.error} />
          {events.loading && !events.data ? <Loading /> : <EventTable events={events.data?.items} />}
        </Card>
      ) : (
        <div className="grid xl:grid-cols-5 gap-4">
          <Card title="Incidents" className="xl:col-span-2" actions={<label className="text-xs text-muted flex items-center gap-1"><input type="checkbox" checked={showClosed} onChange={(e) => setShowClosed(e.target.checked)} />show closed</label>}>
            {incidents.loading && !incidents.data ? <Loading /> : incidents.data?.length ? (
              <ul className="divide-y divide-line">
                {incidents.data.filter((i) => showClosed || i.status !== 'CLOSED').map((i) => (
                  <li key={i.id}>
                    <button onClick={() => setSelectedIncident(i.id)} className={`w-full text-left py-2.5 px-2 rounded-md ${selectedIncident === i.id ? 'bg-accent/10' : 'hover:bg-side'}`}>
                      <div className="flex items-center gap-2"><SeverityBadge severity={i.severity} score={i.severity_score} /><IncidentStatus status={i.status} /><span className="text-[11px] text-muted ml-auto">{fmtTime(i.detected_at)}</span></div>
                      <div className="text-sm font-medium mt-1">{incidentLabel(i).split(' · ').filter((p, n, a) => n !== a.length - 1 && !['High', 'Medium', 'Low'].includes(p)).join(' · ')}</div>
                      <div className="text-xs text-muted">{i.affected_identity} · {i.rules?.join(', ')} · {i.mitre.join(', ') || 'no technique'}</div>
                    </button>
                  </li>
                ))}
              </ul>
            ) : <EmptyState title="No incidents">Run a scenario to generate controlled activity.</EmptyState>}
          </Card>
          <div className="xl:col-span-3">{selectedIncident ? <IncidentDetail id={selectedIncident} /> : <Card><EmptyState title="Select an incident to see its evidence" /></Card>}</div>
        </div>
      )}

      <ConfirmDialog open={!!preview} title={`Run scenario: ${preview?.scenario?.title || ''}`} danger={!fixture}
        confirmLabel={fixture ? 'Run fixture scenario' : preview?.dry_run ? 'Run (dry-run – no changes)' : 'Apply lab change & run activity'}
        requireName={!fixture} busy={busy === 'run'} onCancel={() => setPreview(null)} onConfirm={doRun}>
        {preview && (<>
          <p className="text-muted">{preview.scenario.description}</p>
          <p className="text-warn text-xs">{preview.warning}</p>
          <h4 className="font-medium">Planned configuration changes</h4>
          <ChangeList changes={preview.planned_changes} />
          <h4 className="font-medium">Controlled activity</h4>
          <ul className="text-xs text-muted list-disc pl-5">{preview.activity.map((a, i) => <li key={i}>{a.identity} identity: {a.call} {a.keys?.join(', ') || a.customer_ids?.join(', ') || ''}</li>)}</ul>
          <p className="text-xs text-muted">Mode: {preview.mode}{preview.dry_run ? ' (dry-run)' : ''} · environment revision {preview.environment_revision}</p>
        </>)}
      </ConfirmDialog>
    </div>
  )
}

function Sel({ value, onChange, options, label }) {
  return (
    <select value={value} onChange={onChange} aria-label={label} className="rounded-md bg-card border border-line px-2 py-1">
      {options.map((o) => <option key={o} value={o}>{o || `Any ${label.toLowerCase()}`}</option>)}
    </select>
  )
}

function IncidentDetail({ id }) {
  const { tick, bump, notify } = useApp()
  const nav = useNavigate()
  const inc = useApi(() => api.incident(id), [id, tick], 5000)
  const [busy, setBusy] = useState(false)
  if (inc.error) return <ErrorBox error={inc.error} title="Incident not found" />
  if (!inc.data) return <Loading />
  const d = inc.data
  const ev = d.evidence
  const analyze = async () => {
    setBusy(true)
    try { await api.analyze(id); notify('Attack paths computed', 'success'); bump(); nav('/simulator') } catch (e) { notify(e.message, 'error') } finally { setBusy(false) }
  }
  return (
    <div className="space-y-4">
      <Card title={`#${d.id} ${d.title}`} subtitle={ev.classification}
        actions={<Button variant="primary" icon={FlaskConical} loading={busy} onClick={analyze} disabled={['EXECUTED', 'VERIFIED', 'CLOSED'].includes(d.status)}>Analyze incident</Button>}>
        <div className="flex flex-wrap gap-2 items-center text-xs mb-3">
          <SeverityBadge severity={d.severity} score={d.severity_score} /><IncidentStatus status={d.status} />
          <Pill>affected: {d.affected_identity}</Pill><Pill>confidence: {ev.confidence}</Pill><Pill>mode: {d.mode}</Pill>
          <Pill>detected {fmtTime(d.detected_at)}</Pill>
        </div>
        <p className="text-xs text-muted mb-3">{ev.note}</p>
        {d.analysis.superseded && <p className="text-xs text-warn mb-3">Superseded: {d.analysis.superseded.reason}.</p>}
        <div className="grid md:grid-cols-2 gap-4 text-sm">
          <div>
            <h4 className="text-xs uppercase text-muted mb-1.5">Indicators & detection explanation</h4>
            <ul className="space-y-1.5 text-xs">{ev.evidence.map((e, i) => (
              <li key={i} className="flex gap-2"><Pill className="text-accent2 shrink-0">{e.rule}</Pill><span>{e.description}</span></li>))}
            </ul>
          </div>
          <div className="space-y-3">
            <div>
              <h4 className="text-xs uppercase text-muted mb-1.5">MITRE ATT&CK mapping</h4>
              {d.mitre.length ? d.mitre.map((m) => (
                <div key={m.id} className="text-xs mb-2">
                  <a href={m.url} target="_blank" rel="noreferrer" className="text-accent2 font-medium">{m.id} {m.name}</a>
                  <span className="text-muted"> · {m.basis} · {m.tactics.join(', ')}</span>
                  <p className="text-muted">{m.justification}</p>
                </div>)) : <p className="text-xs text-muted">No technique mapped.</p>}
            </div>
            <div className="text-xs space-y-1">
              <div><span className="text-muted">Observed actors: </span>{ev.observed_actors.join(', ')}</div>
              <div><span className="text-muted">Related resources: </span>{ev.target_resources.join(', ') || '—'}</div>
              {ev.sessions.length > 0 && <div><span className="text-muted">Known role sessions: </span>{ev.sessions.map((s) => `${s.role_id} (issued ${fmtTime(s.issued_at)})`).join('; ')}</div>}
            </div>
            <div>
              <h4 className="text-xs uppercase text-muted mb-1">Recommended investigation</h4>
              <ul className="list-disc pl-4 text-xs text-muted">{ev.recommended_investigation.map((s, i) => <li key={i}>{s}</li>)}</ul>
            </div>
            <AnalystFeedback incident={d} />
          </div>
        </div>
      </Card>
      <Card title="Evidence timeline" subtitle={`${ev.timeline.length} supporting events`}>
        <ol className="relative border-l border-line ml-2 space-y-2">
          {ev.timeline.map((t) => (
            <li key={t.event_id} className="ml-4 text-xs">
              <span className={`absolute -left-[5px] mt-1 w-2.5 h-2.5 rounded-full ${t.outcome === 'success' ? 'bg-ok' : t.outcome === 'denied' ? 'bg-bad' : 'bg-warn'}`} />
              <span className="text-muted">{fmtTime(t.time)}</span> · <b>{t.service}:{t.event_name}</b> by {t.actor}{t.session ? ` (session ${t.session})` : ''} → {(t.targets || []).join(', ') || '—'} · <span>{t.outcome}</span> <SourceBadge source={t.data_source} />
            </li>
          ))}
        </ol>
        {d.status !== 'DETECTED' && <button onClick={() => nav('/simulator')} className="mt-3 text-xs text-accent2 flex items-center gap-1">Continue in containment simulator <ArrowRight size={12} /></button>}
      </Card>
    </div>
  )
}

const DISPOSITIONS = [['true_positive', 'True positive'], ['benign_true_positive', 'Benign (expected)'], ['false_positive', 'False positive']]

// Feedback stage of the threat-intelligence lifecycle: analyst disposition feeds rule-refinement suggestions.
function AnalystFeedback({ incident }) {
  const { bump, notify } = useApp()
  const [analyst, setAnalyst] = useState('')
  const [notes, setNotes] = useState('')
  const [busy, setBusy] = useState(null)
  const [showClosed, setShowClosed] = useState(false)
  const history = incident.analysis.analyst_feedback || []
  const latest = history[history.length - 1]
  const send = async (disposition) => {
    setBusy(disposition)
    try {
      await api.feedback(incident.id, { disposition, analyst: analyst.trim(), notes })
      notify('Analyst feedback recorded', 'success'); setNotes(''); bump()
    } catch (e) { notify(e.message, 'error') } finally { setBusy(null) }
  }
  return (
    <div>
      <h4 className="text-xs uppercase text-muted mb-1">Analyst feedback</h4>
      {latest && <p className="text-xs mb-1.5">Latest: <b>{latest.disposition.replaceAll('_', ' ')}</b> by {latest.analyst}{latest.notes ? ` – ${latest.notes}` : ''}</p>}
      <div className="flex flex-wrap gap-1.5 mb-1.5">
        <input value={analyst} onChange={(e) => setAnalyst(e.target.value)} placeholder="Analyst" aria-label="Analyst name"
          className="rounded-md bg-side border border-line px-2 py-1 text-xs w-28" />
        <input value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Notes (optional)" aria-label="Feedback notes"
          className="rounded-md bg-side border border-line px-2 py-1 text-xs flex-1 min-w-32" />
      </div>
      <div className="flex flex-wrap gap-1.5">
        {DISPOSITIONS.map(([k, l]) => <Button key={k} className="!px-2 !py-1 !text-xs" disabled={!analyst.trim()} loading={busy === k} onClick={() => send(k)}>{l}</Button>)}
      </div>
    </div>
  )
}
