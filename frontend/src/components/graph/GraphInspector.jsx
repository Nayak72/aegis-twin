import { Crosshair, MousePointerClick, X } from 'lucide-react'
import { EmptyState, IconButton, JsonBlock, Mono, StatusDot, Tag, cx } from '../ui'
import { EDGE_LABEL, TYPE_LABEL, displayName } from './graphStyles'

// Everything shown here is read from the snapshot that is currently displayed - never re-fetched.
export function findElement(graph, selection) {
  if (!graph || !selection) return null
  const list = selection.group === 'edges' ? graph.edges : graph.nodes
  return list.find((e) => e.data.id === selection.id)?.data || null
}

function Row({ label, children }) {
  return <div className="grid grid-cols-[96px_1fr] gap-3 py-1.5 border-b border-line-subtle last:border-0 text-xs"><dt className="text-muted">{label}</dt><dd className="min-w-0 text-fg2">{children}</dd></div>
}

const nodeName = (graph, id) => displayName(graph?.nodes.find((n) => n.data.id === id)?.data.label || id)

export default function GraphInspector({ graph, selection, snapshotLabel, snapshotMeta, paths = [], onClose, onSelect, className, diff, onFocus }) {
  const d = findElement(graph, selection)
  if (!d) {
    return (
      <div className={className}>
        <EmptyState icon={MousePointerClick} title={selection ? 'Not in this snapshot' : 'Nothing selected'} compact>
          {selection ? 'The selected element does not exist in the displayed snapshot.' : `Select a resource or relationship. Details come from the ${snapshotLabel || 'displayed'} snapshot.`}
        </EmptyState>
      </div>
    )
  }
  const isEdge = !!d.source
  const related = isEdge ? [] : (graph.edges || []).filter((e) => e.data.source === d.id || e.data.target === d.id)
  const inPaths = paths.filter((p) => (isEdge ? (p.hops || []).some((h) => h.from === d.source && h.to === d.target && (h.edge_types || []).includes(d.type)) : p.nodes.includes(d.id)))
  return (
    <div className={cx('min-w-0', className)} aria-label="Resource inspector">
      <div className="flex items-start justify-between gap-2 mb-3">
        <div className="min-w-0">
          <div className="t-meta mb-0.5">{isEdge ? 'Relationship' : TYPE_LABEL[d.type] || d.type}</div>
          <div className="text-[14px] font-semibold truncate">{isEdge ? EDGE_LABEL[d.type] || d.type : displayName(d.label)}</div>
        </div>
        <div className="flex">
          {onFocus && !isEdge && <IconButton icon={Crosshair} label="Focus resource" onClick={() => onFocus(d.id)} />}
          {onClose && <IconButton icon={X} label="Close inspector" onClick={onClose} />}
        </div>
      </div>
      <dl>
        {isEdge ? <>
          <Row label="Source"><button type="button" className="hover:text-fg underline-offset-2 hover:underline text-left" onClick={() => onSelect?.({ group: 'nodes', id: d.source })}>{nodeName(graph, d.source)}</button></Row>
          <Row label="Target"><button type="button" className="hover:text-fg underline-offset-2 hover:underline text-left" onClick={() => onSelect?.({ group: 'nodes', id: d.target })}>{nodeName(graph, d.target)}</button></Row>
          <Row label="Type"><span className="mono">{d.type}</span></Row>
          <Row label="Authorization">{d.tombstone ? <StatusDot tone="ok">Blocked in this snapshot</StatusDot> : d.status === 'unknown' ? <StatusDot tone="warn">Unknown</StatusDot> : <StatusDot tone="neutral">Allowed</StatusDot>}</Row>
          {(d.permissions || d.actions)?.length > 0 && <Row label="Permissions"><div className="flex flex-wrap gap-1">{(d.permissions || d.actions).map((a) => <Tag key={a} mono>{a}</Tag>)}</div></Row>}
          <Row label="Attack path">{d.on_path ? <StatusDot tone="bad">Participates</StatusDot> : d.attack_edge ? 'Traversable, not on a computed path' : 'Not attacker-traversable (dependency)'}</Row>
          {(d.change_type || (d.diff && d.diff !== 'unchanged')) && <Row label="Change">
            {d.change_type ? <><span className="mono text-fg">{d.change_type}</span>{d.change_reason && <div className="text-muted">{d.change_reason}</div>}</> : d.diff}
            {d.supporting_operation && <div className="t-meta mt-0.5">by <span className="mono">{d.supporting_operation.op} {d.supporting_operation.target}{d.supporting_operation.policy_name ? ` · ${d.supporting_operation.policy_name}` : ''}</span></div>}
            {d.tombstone && <div className="t-meta">Shown as a tombstone; not attacker-traversable.</div>}
          </Row>}
          {d.via_role && <Row label="Via role"><Mono>{d.via_role}</Mono></Row>}
          {d.statements?.length > 0 && <Row label="Policy">{d.statements.map((s) => <div key={s}><Mono copy>{s}</Mono></div>)}</Row>}
          {d.resources?.length > 0 && <Row label="Resources">{d.resources.map((r) => <div key={r}><Mono copy>{r}</Mono></div>)}</Row>}
        </> : <>
          <Row label="Name"><Mono copy>{d.label}</Mono></Row>
          {d.email && <Row label="Email"><Mono copy>{d.email}</Mono></Row>}
          {(d.resource_name || d.arn) && <Row label="Resource name"><Mono copy>{d.resource_name || d.arn}</Mono></Row>}
          <Row label="State">{d.type === 'APPLICATION_SERVICE'
            ? <StatusDot tone={{ operational: 'ok', unavailable: 'bad', degraded: 'warn', stopped: 'off' }[d.status] || 'warn'}>{d.status}</StatusDot>
            : <StatusDot tone={d.status === 'active' ? 'neutral' : 'off'}>{String(d.status).replaceAll('_', ' ')}</StatusDot>}</Row>
          {d.status_reason && <Row label="Reason">{d.status_reason}</Row>}
          {(d.compromised || d.exposed) && <Row label="Exposure">{d.compromised && <StatusDot tone="bad">Affected identity / session</StatusDot>}{d.exposed && <StatusDot tone="bad">Critical asset reachable</StatusDot>}</Row>}
          {d.criticality > 0 && <Row label="Criticality"><span className="num">{d.criticality}</span>{d.critical ? ' · critical' : ''}</Row>}
          {d.issued_to && <Row label="Session">issued to {d.issued_to}<div className="t-meta mono">{d.issued_at}</div></Row>}
          {d.access_keys?.length > 0 && <Row label="Access keys">{d.access_keys.map((k) => <div key={k.id} className="flex gap-2"><Mono>{k.id}</Mono><span className={k.status === 'Active' ? 'text-fg2' : 'text-muted'}>{k.status}</span></div>)}</Row>}
          {d.policies?.length > 0 && <Row label="Policies"><div className="flex flex-wrap gap-1">{d.policies.map((p) => <Tag key={p} mono>{p}</Tag>)}</div></Row>}
          {(() => {
            const nc = diff?.node_changes?.find((x) => x.id === d.id)
            if (!nc?.exposure) return null
            const tone = { REACHABLE: 'bad', NOT_REACHABLE: 'ok', UNKNOWN: 'warn' }[nc.exposure_after] || 'neutral'
            return <Row label="Exposure">{nc.exposure_before?.toLowerCase().replace('_', ' ')} → <StatusDot tone={tone}>{nc.exposure_after?.toLowerCase().replace('_', ' ')}</StatusDot>
              <div className="t-meta">{diff.evidence_quality}{diff.discovery_complete === false ? ' · discovery incomplete' : ''}</div></Row>
          })()}
          {d.diff && d.diff !== 'unchanged' && <Row label="Change">{d.diff}</Row>}
          {related.length > 0 && <Row label="Relationships">
            <ul className="space-y-0.5">{related.map((e) => (
              <li key={e.data.id}><button type="button" onClick={() => onSelect?.({ group: 'edges', id: e.data.id })} className={cx('text-left hover:text-fg', e.data.tombstone && 'line-through text-muted', e.data.on_path && 'text-bad')}>
                {e.data.source === d.id ? '→' : '←'} {EDGE_LABEL[e.data.type] || e.data.type} · {nodeName(graph, e.data.source === d.id ? e.data.target : e.data.source)}
              </button></li>))}</ul>
          </Row>}
        </>}
        {inPaths.length > 0 && <Row label="Attack paths">{inPaths.map((p, i) => <div key={i} className="text-bad">{p.labels.map(displayName).join(' → ')}</div>)}</Row>}
      </dl>
      {snapshotMeta && <div className="mt-3 t-meta">Snapshot: {snapshotLabel}{snapshotMeta.revision ? <> · <span className="mono">{snapshotMeta.revision}</span></> : null}{snapshotMeta.captured ? ` · ${snapshotMeta.captured}` : ''}</div>}
      {isEdge && d.statements?.length === 0 && d.actions?.length > 0 && <JsonBlock label="Raw" value={d} maxHeight={160} />}
    </div>
  )
}
