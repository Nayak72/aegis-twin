import { Download, FileJson, FileSpreadsheet, FileText } from 'lucide-react'
import { useState } from 'react'
import { api } from '../api/client'
import SeverityBadge from '../components/SeverityBadge'
import { Button, Card, EmptyState, ErrorBox, IncidentStatus, Loading, PageHeader, Pill, StatusBadge, fmtTime, pct } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useApi } from '../hooks/usePolling'

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }))
  const a = document.createElement('a')
  a.href = url; a.download = name; a.click()
  URL.revokeObjectURL(url)
}

export default function Reports() {
  const { tick, notify, selectedIncident, setSelectedIncident } = useApp()
  const incidents = useApi(() => api.incidents(), [tick])
  const metrics = useApi(() => api.metrics(), [tick])
  const suggestions = useApi(() => api.ruleSuggestions(), [tick])
  const report = useApi(() => (selectedIncident ? api.report(selectedIncident) : Promise.resolve(null)), [selectedIncident, tick])
  const [busy, setBusy] = useState(false)
  const r = report.data
  const ev = metrics.data?.evaluation

  const dlJson = async () => {
    setBusy(true)
    try { download(`aegistwin-incident-${selectedIncident}.json`, JSON.stringify(await api.report(selectedIncident), null, 2), 'application/json') }
    catch (e) { notify(e.message, 'error') } finally { setBusy(false) }
  }

  return (
    <div className="space-y-4">
      <PageHeader title="Reports" description="Incident reports are generated from stored evidence, simulations, approvals, execution results and verifications. Fixture reports are labelled SIMULATED.">
        <a href={api.evaluationCsvUrl()}><Button icon={FileSpreadsheet}>Evaluation CSV</Button></a>
      </PageHeader>
      <div className="grid xl:grid-cols-3 gap-4">
        <Card title="Incident history">
          {incidents.loading && !incidents.data ? <Loading /> : incidents.data?.length ? (
            <ul className="divide-y divide-line">
              {incidents.data.map((i) => (
                <li key={i.id}>
                  <button onClick={() => setSelectedIncident(i.id)} className={`w-full text-left py-2 px-2 rounded-md text-sm ${selectedIncident === i.id ? 'bg-accent/10' : 'hover:bg-side'}`}>
                    <div className="flex items-center gap-2"><SeverityBadge severity={i.severity} /><IncidentStatus status={i.status} /></div>
                    <div className="mt-0.5">#{i.id} {i.title}</div>
                    <div className="text-xs text-muted">{fmtTime(i.detected_at)} · {i.mode}</div>
                  </button>
                </li>
              ))}
            </ul>
          ) : <EmptyState icon={FileText} title="No incidents yet" />}
        </Card>
        <Card title={r ? `Incident report #${r.incident_id}` : 'Incident report'} className="xl:col-span-2"
          actions={selectedIncident && <>
            <Button icon={FileJson} loading={busy} onClick={dlJson}>JSON</Button>
            <a href={api.reportHtmlUrl(selectedIncident)}><Button icon={Download}>HTML</Button></a>
          </>}>
          <ErrorBox error={report.error} />
          {!selectedIncident ? <EmptyState title="Select an incident" /> : !r ? <Loading /> : (
            <div className="space-y-3 text-sm">
              <div className={`rounded-md px-3 py-1.5 text-xs font-semibold ${r.execution_mode === 'fixture' ? 'bg-warn/15 text-amber-300' : 'bg-ok/15 text-green-300'}`}>{r.report_type}</div>
              <div className="flex flex-wrap gap-2 text-xs"><SeverityBadge severity={r.threat_overview.severity} score={r.threat_overview.severity_score} /><Pill>{r.threat_overview.classification}</Pill><Pill>affected: {r.affected_identity}</Pill><Pill>status: {r.status}</Pill></div>
              <Section title="MITRE ATT&CK">{r.mitre_attack.map((m) => `${m.id} ${m.name} (${m.basis})`).join('; ') || 'none'}</Section>
              <Section title="Critical exposure">{r.critical_resource_exposure.reachable?.join(', ') || 'not analyzed'}</Section>
              <Section title="Attack paths">{r.attack_paths.map((p) => p.path.join(' → ')).join('; ') || '—'}</Section>
              <Section title="Strategies compared">
                <table className="w-full text-xs mt-1"><tbody>{r.strategies_compared.map((s, i) => (
                  <tr key={i} className="border-b border-line/50"><td className="py-1">{s.recommended ? '★ ' : ''}{s.strategy}</td><td>R {pct(s.risk_reduction)}</td><td>D {s.applicable ? pct(s.disruption) : 'n/a'}</td><td>S {s.score ?? 'n/a'}</td></tr>))}</tbody></table>
              </Section>
              <Section title="Selected action & approval">{r.selected_action ? `${r.selected_action.strategy} – approved by ${r.human_approval?.approved_by} at ${fmtTime(r.human_approval?.approved_at)}` : 'none'}</Section>
              <Section title="Remediation">{r.remediation_result ? `${r.remediation_result.status} (${r.remediation_result.mode})` : 'not executed'}</Section>
              <Section title="Verification">{r.verification ? <span className="flex flex-wrap gap-2">security <StatusBadge status={r.verification.security_objective} /> document <StatusBadge status={r.verification.document_service} /> reporting <StatusBadge status={r.verification.reporting_service} /> prediction <StatusBadge status={r.verification.prediction_matched} /></span> : 'not verified'}</Section>
              <Section title="Predicted vs actual disruption">{r.predicted_vs_actual_disruption ? `${pct(r.predicted_vs_actual_disruption.predicted)} vs ${pct(r.predicted_vs_actual_disruption.actual)}` : '—'}</Section>
              <Section title="Conclusion">{r.conclusion}</Section>
            </div>
          )}
        </Card>
      </div>
      <Card title="Remediation history">
        {metrics.data?.recent_actions?.length ? (
          <table className="w-full text-xs"><thead className="text-muted text-left"><tr><th className="py-1">Action</th><th>Incident</th><th>Strategy</th><th>Approval</th><th>Execution</th><th>Approver</th><th>Created</th></tr></thead>
            <tbody>{metrics.data.recent_actions.map((a) => <tr key={a.id} className="border-t border-line/60"><td className="py-1">#{a.id}</td><td>#{a.incident_id}</td><td>{a.strategy}</td><td>{a.approval_status}</td><td>{a.execution_status}</td><td>{a.approved_by}</td><td>{fmtTime(a.created_at)}</td></tr>)}</tbody></table>
        ) : <EmptyState title="No remediation actions yet" />}
      </Card>
      <Card title="Scenario evaluation summary" subtitle={ev ? `Generated ${fmtTime(ev.generated_at)} by scripts/run_evaluation.py · ${ev.mode} mode` : 'Run: python scripts/run_evaluation.py'}>
        {!ev ? <EmptyState title="No evaluation results yet">The evaluation script runs the four scenarios and the normal-activity baseline end-to-end and writes CSV/JSON results.</EmptyState> : (<>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-sm mb-3">
            {Object.entries(ev.detection).map(([k, v]) => <div key={k} className="rounded-lg bg-side p-2"><div className="text-[11px] text-muted">{k.replaceAll('_', ' ')}</div><div className="font-semibold">{v ?? 'n/a'}</div></div>)}
          </div>
          <div className="overflow-auto">
            <table className="w-full text-xs"><thead className="text-muted text-left"><tr>{Object.keys(ev.cases[0]).map((k) => <th key={k} className="py-1 pr-2 font-medium">{k}</th>)}</tr></thead>
              <tbody>{ev.cases.map((c, i) => <tr key={i} className="border-t border-line/60">{Object.keys(ev.cases[0]).map((k) => <td key={k} className="py-1 pr-2">{String(c[k] ?? '')}</td>)}</tr>)}</tbody></table>
          </div>
          {ev.detection_cases && (<>
            <h4 className="text-xs uppercase text-muted mt-4 mb-1">Robustness checks of the 4 scenarios (not additional scenarios)</h4>
            <div className="overflow-auto">
              <table className="w-full text-xs"><thead className="text-muted text-left"><tr><th className="py-1 pr-2 font-medium">Case</th><th className="pr-2 font-medium">Label</th><th className="pr-2 font-medium">Outcome</th><th className="pr-2 font-medium">Open incidents</th><th className="pr-2 font-medium">Superseded</th><th className="font-medium">Description</th></tr></thead>
                <tbody>{ev.detection_cases.map((c) => <tr key={c.case} className="border-t border-line/60"><td className="py-1 pr-2">{c.case}</td><td className="pr-2">{c.label}</td><td className={`pr-2 font-medium ${['TP', 'TN'].includes(c.outcome) ? 'text-ok' : 'text-bad'}`}>{c.outcome}</td><td className="pr-2">{c.open_incidents} {c.severities}</td><td className="pr-2">{c.superseded_incidents}</td><td className="text-muted">{c.description}</td></tr>)}</tbody></table>
            </div>
          </>)}
          {ev.randomized_cases && (
            <p className="text-xs mt-3"><b>Randomized variants of the 4 scenarios:</b> {ev.randomized_cases.length} seeded perturbations (timing, object keys, attacker networks, shuffled delivery, noise) – {ev.randomized_cases.filter((r) => ['TP', 'TN'].includes(r.outcome)).length} correct, misses / false alarms: {ev.randomized_cases.filter((r) => ['FN', 'FP'].includes(r.outcome)).map((r) => r.case).join(', ') || 'none'}.</p>
          )}
          {ev.r06_sensitivity && (<>
            <h4 className="text-xs uppercase text-muted mt-4 mb-1">R06 sensitivity – Document Service calls within 45 s (normal limit 5 / 60 s)</h4>
            <div className="flex flex-wrap gap-1">{ev.r06_sensitivity.map((r) => (
              <span key={r.invocations_in_45s} className={`rounded border px-2 py-1 text-xs ${r.incident ? 'border-bad/50 text-red-300' : 'border-line text-muted'}`}>
                {r.invocations_in_45s} calls: {r.incident ? `alert (${r.severity})` : 'no alert'}</span>))}</div>
          </>)}
          <p className="text-xs text-muted mt-2">{ev.note}</p>
        </>)}
      </Card>
      <Card title="Rule refinement suggestions" subtitle="Feedback loop: derived from incidents analysts marked benign or false positive. Nothing is applied automatically.">
        {suggestions.data?.rate_thresholds?.length > 0 && (
          <table className="w-full text-xs mb-3"><thead className="text-muted text-left"><tr><th className="py-1 font-medium">Identity</th><th className="font-medium">R06 limit</th><th className="font-medium">Observed peak / window</th><th className="font-medium">Legit ops</th><th className="font-medium">Suggested</th><th className="font-medium">Advice</th></tr></thead>
            <tbody>{suggestions.data.rate_thresholds.map((r) => <tr key={r.identity} className="border-t border-line/60"><td className="py-1">{r.identity}</td><td>{r.current_limit}</td><td>{r.observed_peak_per_window}</td><td>{r.legitimate_operations}</td><td>{r.suggested_limit ?? '—'}</td><td className="text-muted">{r.advice}</td></tr>)}</tbody></table>
        )}
        {suggestions.data && (suggestions.data.expected_operation_candidates.length || suggestions.data.expected_source_candidates.length) ? (
          <div className="text-xs space-y-1">
            {suggestions.data.expected_source_candidates.map((s, i) => <div key={`s${i}`}>Add <span className="mono">{s.add_expected_source_cidr}</span> to <b>{s.identity}</b> expected_source_cidrs <span className="text-muted">(incidents {s.incidents.join(', ')}; {s.dispositions.join(', ')})</span></div>)}
            {suggestions.data.expected_operation_candidates.map((s, i) => <div key={`o${i}`}>Add expected operation <b>{s.service}:{s.event_name}</b> on {s.resources.join(', ') || '*'} for <b>{s.identity}</b> <span className="text-muted">(incidents {s.incidents.join(', ')})</span></div>)}
            <p className="text-muted pt-1">{suggestions.data.note}</p>
          </div>
        ) : <EmptyState title="No suggestions yet">Record analyst feedback on incidents (Threat Intelligence page).</EmptyState>}
      </Card>
    </div>
  )
}

function Section({ title, children }) {
  return <div><div className="text-xs uppercase text-muted">{title}</div><div className="text-sm">{children}</div></div>
}
