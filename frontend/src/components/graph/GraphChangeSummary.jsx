import { EDGE_LABEL, displayName } from './graphStyles'

const SIGN = { REMOVED: ['−', 'text-muted'], BLOCKED: ['⊘', 'text-ok'], SESSION_EXPIRED: ['⌛', 'text-muted'], RESOURCE_UNAVAILABLE: ['?', 'text-warn'],
  UNKNOWN: ['?', 'text-warn'], PERMISSION_CHANGED: ['~', 'text-warn'], ADDED: ['+', 'text-warn'] }
const ORDER = ['BLOCKED', 'REMOVED', 'SESSION_EXPIRED', 'PERMISSION_CHANGED', 'UNKNOWN', 'RESOURCE_UNAVAILABLE', 'ADDED']

// Relationship changes verbatim from the backend diff, with the backend's change reason (never inferred from colours).
export default function GraphChangeSummary({ diff, before, after, limit = 8, label = 'predicted' }) {
  if (!diff) return null
  const name = (id) => displayName([...(after?.nodes || []), ...(before?.nodes || [])].find((n) => n.data.id === id)?.data.label || id)
  const changes = [...(diff.relationship_changes || [])].filter((r) => r.attack_edge || r.change_type !== 'PERMISSION_CHANGED')
    .sort((a, b) => ORDER.indexOf(a.change_type) - ORDER.indexOf(b.change_type))
  const touched = new Set(changes.flatMap((r) => [r.source, r.target]))
  const preserved = (after?.edges || []).map((e) => e.data)
    .filter((e) => !e.tombstone && (e.diff === 'unchanged' || !e.diff) && e.type !== 'RUNS_AS' && (touched.has(e.source) || touched.has(e.target))).slice(0, limit)
  const services = diff.service_changes || []
  return (
    <div className="text-xs">
      {!changes.length && <p className="text-fg2 mb-2">The authorization topology is unchanged{services.length ? '; only service state changes:' : '.'}</p>}
      {diff.exposure?.unknown_after?.length > 0 && <p className="text-warn mb-2">Exposure UNKNOWN for {diff.exposure.unknown_after.map(name).join(', ')} — not counted as contained.</p>}
      {diff.discovery_complete === false && <p className="text-warn mb-2">The later snapshot's discovery was incomplete; absences are not evidence of containment.</p>}
      <ul>
        {changes.map((r) => {
          const [sign, cls] = SIGN[r.change_type] || ['·', 'text-muted']
          return (
            <li key={r.edge_id} className="grid grid-cols-[16px_1fr] gap-2 py-1.5 border-b border-line-subtle last:border-0">
              <span className={`mono ${cls}`} aria-hidden>{sign}</span>
              <span className="min-w-0"><span className="text-fg">{name(r.source)} → {name(r.target)}</span> <span className="text-muted">· {EDGE_LABEL[r.relationship_type] || r.relationship_type}</span>
                <span className="block"><span className="mono text-fg2">{r.change_type}</span> <span className="t-meta">{r.change_reason}{r.traversable_after === false && r.traversable_before ? ' · no longer traversable' : ''} · {r.evidence_quality || label}</span></span></span>
            </li>
          )
        })}
        {services.map((s) => (
          <li key={`svc${s.id}`} className="grid grid-cols-[16px_1fr] gap-2 py-1.5 border-b border-line-subtle last:border-0"><span className="mono text-warn" aria-hidden>~</span>
            <span><span className="text-fg">{name(s.id)}</span> <span className="text-muted">· {s.status_before} → {s.status_after}</span></span></li>
        ))}
        {preserved.map((e) => (
          <li key={`p${e.id}`} className="grid grid-cols-[16px_1fr] gap-2 py-1.5 border-b border-line-subtle last:border-0"><span className="mono text-muted" aria-hidden>=</span>
            <span><span className="text-fg">{name(e.source)} → {name(e.target)}</span> <span className="text-muted">· {EDGE_LABEL[e.type] || e.type}</span>
              <span className="block t-meta">{e.attack_edge ? 'Preserved access' : 'Preserved legitimate dependency'}</span></span></li>
        ))}
      </ul>
    </div>
  )
}
