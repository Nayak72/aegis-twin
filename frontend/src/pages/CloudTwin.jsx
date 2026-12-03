import { RefreshCw } from 'lucide-react'
import { useState } from 'react'
import { api } from '../api/client'
import CloudGraph, { GraphLegend } from '../components/CloudGraph'
import IncidentPicker from '../components/IncidentPicker'
import { Button, Card, ErrorBox, JsonBlock, Loading, PageHeader } from '../components/ui'
import { useApp } from '../context/AppContext'
import { useApi } from '../hooks/usePolling'

const TYPES = [['IAM_USER', 'Users'], ['IAM_ROLE', 'Roles'], ['ROLE_SESSION', 'Sessions'], ['S3_BUCKET', 'S3'],
  ['DYNAMODB_TABLE', 'DynamoDB'], ['LAMBDA_FUNCTION', 'Lambda'], ['APPLICATION_SERVICE', 'Services'], ['EXTERNAL_PRINCIPAL', 'External']]

export default function CloudTwin() {
  const { selectedIncident, tick, bump, notify } = useApp()
  const [view, setView] = useState('attack')
  const [hidden, setHidden] = useState([])
  const [showPaths, setShowPaths] = useState(true)
  const [hideDeps, setHideDeps] = useState(false)
  const [sel, setSel] = useState(null)
  const [refreshing, setRefreshing] = useState(false)
  const [analyzing, setAnalyzing] = useState(false)
  const analyze = async () => {
    setAnalyzing(true)
    try { await api.analyze(selectedIncident); setView('attack'); notify('Attack paths computed', 'success'); bump() }
    catch (e) { notify(e.code === 'invalid_transition' ? 'This incident is closed or already contained and cannot be re-analyzed.' : e.message, 'error') }
    finally { setAnalyzing(false) }
  }
  const twin = useApi(() => api.twin(selectedIncident, view), [selectedIncident, view, tick])
  const env = useApi(() => api.environment(), [tick])

  const refresh = async () => {
    setRefreshing(true)
    try { await api.refreshEnvironment(); notify('Environment re-discovered', 'success'); bump() } catch (e) { notify(e.message, 'error') } finally { setRefreshing(false) }
  }
  const toggle = (t) => setHidden((h) => (h.includes(t) ? h.filter((x) => x !== t) : [...h, t]))
  const analysis = twin.data?.analysis

  return (
    <div className="space-y-4">
      <PageHeader title="Cloud Twin" description="Graph of lab identities, permissions and resources built from the current (fixture or discovered) configuration. Red edges are computed attack paths from the incident's starting identities.">
        <Button icon={RefreshCw} loading={refreshing} onClick={refresh}>Refresh discovery</Button>
      </PageHeader>
      <div className="flex flex-wrap items-center gap-3">
        <IncidentPicker allowNone />
        {selectedIncident && (
          <select value={view} onChange={(e) => setView(e.target.value)} className="rounded-lg bg-card border border-line px-3 py-1.5 text-sm" aria-label="Graph view">
            <option value="attack">Incident attack graph (at analysis time)</option>
            <option value="actual">Actual current graph (after remediation)</option>
          </select>
        )}
        <div className="flex flex-wrap gap-1.5">
          {TYPES.map(([t, l]) => (
            <button key={t} onClick={() => toggle(t)} className={`rounded-md border px-2 py-1 text-xs ${hidden.includes(t) ? 'border-line text-muted line-through' : 'border-accent/40 text-fg bg-accent/10'}`}>{l}</button>
          ))}
        </div>
        <label className="text-xs text-muted flex items-center gap-1.5"><input type="checkbox" checked={showPaths} onChange={(e) => setShowPaths(e.target.checked)} />Attack paths</label>
        <label className="text-xs text-muted flex items-center gap-1.5"><input type="checkbox" checked={hideDeps} onChange={(e) => setHideDeps(e.target.checked)} />Hide dependency edges</label>
      </div>
      <ErrorBox error={twin.error} />
      {twin.data?.note && selectedIncident && (
        <div className="rounded-lg border border-warn/50 bg-warn/10 p-3 text-sm text-amber-200 flex flex-wrap items-center justify-between gap-3">
          <span>This incident has not been analyzed yet, so the graph below is the normal environment without attack paths.</span>
          <Button variant="primary" loading={analyzing} onClick={analyze}>Analyze incident</Button>
        </div>
      )}
      <div className="grid xl:grid-cols-4 gap-4">
        <div className="xl:col-span-3 space-y-2">
          {twin.loading && !twin.data ? <Loading /> : twin.data && (
            <CloudGraph graph={twin.data.graph} hiddenTypes={hidden} showAttackPaths={showPaths} hideServiceEdges={hideDeps} onSelect={setSel} height={560} />
          )}
          <GraphLegend />
        </div>
        <div className="space-y-4">
          <Card title={sel ? (sel.group === 'nodes' ? 'Node details' : 'Relationship details') : 'Details'}>
            {!sel ? <p className="text-xs text-muted">Click a node or edge to inspect its metadata and the policy statements responsible for the relationship.</p> : sel.group === 'nodes' ? (
              <NodeDetails data={sel.data} env={env.data?.environment} />
            ) : (
              <dl className="text-xs space-y-1.5">
                <Row k="Relationship" v={sel.data.type} /><Row k="From" v={sel.data.source} /><Row k="To" v={sel.data.target} />
                <Row k="Status" v={sel.data.status} /><Row k="Actions" v={(sel.data.actions || []).join(', ') || '—'} />
                <Row k="Supporting statements" v={(sel.data.statements || []).join(', ') || '—'} />
                {sel.data.via_role && <Row k="Via execution role" v={sel.data.via_role} />}
                {sel.data.requirement && <Row k="Requirement" v={`${sel.data.requirement} (${sel.data.principal})`} />}
                {sel.data.resources?.length > 0 && <JsonBlock label="Resources" value={sel.data.resources} />}
                <p className="text-muted pt-1">{sel.data.attack_edge ? 'Attacker-traversable permission edge.' : 'Not traversed by attack analysis (dependency / execution relationship).'}</p>
              </dl>
            )}
          </Card>
          {analysis && (
            <Card title="Blast radius">
              <div className="text-xs space-y-1">
                <Row k="Reachable critical" v={analysis.reachable_critical.join(', ') || 'none'} />
                <Row k="Unknown critical" v={analysis.unknown_critical.join(', ') || 'none'} />
                <Row k="Attack paths" v={analysis.paths.length} />
                <ul className="pt-1 space-y-1">{analysis.paths.map((p, i) => <li key={i} className="text-fg/90">{p.labels.join(' → ')} <span className="text-muted">({p.evidence})</span></li>)}</ul>
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  )
}

function Row({ k, v }) {
  return <div className="flex justify-between gap-3"><dt className="text-muted">{k}</dt><dd className="text-right break-all">{String(v)}</dd></div>
}

function NodeDetails({ data, env }) {
  const ident = env?.identities?.find((i) => i.id === data.id)
  const res = env?.resources?.find((r) => r.id === data.id)
  return (
    <div className="text-xs space-y-1.5">
      <Row k="Name" v={data.label} /><Row k="Type" v={data.type} /><Row k="Status" v={data.status} />
      {data.arn && <Row k="ARN" v={data.arn} />}
      <Row k="Criticality" v={data.criticality} /><Row k="Critical asset" v={data.critical ? 'yes' : 'no'} />
      <Row k="Lab protected" v={data.protected ? 'yes (never remediated)' : 'no'} />
      {data.issued_at && <Row k="Session issued" v={new Date(data.issued_at).toLocaleString()} />}
      {data.access_keys?.length > 0 && <Row k="Access keys" v={data.access_keys.map((k) => `${k.id} ${k.status}`).join(', ')} />}
      {ident && ident.policies.map((p) => <JsonBlock key={p.name} label={`${p.kind} policy: ${p.name}`} value={p.document} />)}
      {ident?.trust_policy && <JsonBlock label="Trust policy" value={ident.trust_policy} />}
      {ident?.permissions_boundary && <JsonBlock label={`Permissions boundary: ${ident.permissions_boundary.name}`} value={ident.permissions_boundary.document} />}
      {res?.objects?.length > 0 && <Row k="Designated objects" v={res.objects.length} />}
      {res?.resource_policy && <JsonBlock label="Resource policy (evaluated)" value={res.resource_policy} />}
    </div>
  )
}
