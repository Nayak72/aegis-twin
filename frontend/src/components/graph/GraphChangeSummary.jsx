import { EDGE_LABEL, displayName } from './graphStyles'

// Relationship changes taken verbatim from the backend graph diff (never inferred from colours).
export default function GraphChangeSummary({ diff, before, after, limit = 8 }) {
  if (!diff) return null
  const name = (g, id) => displayName(g?.nodes.find((n) => n.data.id === id)?.data.label || id)
  const edge = (g, id) => g?.edges.find((e) => e.data.id === id)?.data
  const removed = diff.removed_edges.map((id) => edge(before, id)).filter(Boolean)
  const added = diff.added_edges.map((id) => edge(after, id)).filter(Boolean)
  const touched = new Set(removed.flatMap((e) => [e.source, e.target]))
  const preserved = (after?.edges || []).map((e) => e.data)
    .filter((e) => !e.tombstone && (e.diff === 'unchanged' || !e.diff) && e.type !== 'RUNS_AS' && (touched.has(e.source) || touched.has(e.target))).slice(0, limit)
  const changedNodes = diff.changed_nodes.map((id) => ({ id, b: before?.nodes.find((n) => n.data.id === id)?.data, a: after?.nodes.find((n) => n.data.id === id)?.data }))
    .filter((x) => x.a && x.b && (x.a.status !== x.b.status || x.a.credential_active !== x.b.credential_active))
  const row = (sign, e, g, note, cls) => (
    <li key={`${sign}${e.id}`} className="grid grid-cols-[14px_1fr] gap-2 py-1.5 border-b border-line-subtle last:border-0">
      <span className={`mono ${cls}`} aria-label={{ '−': 'removed', '+': 'added', '=': 'preserved' }[sign]}>{sign}</span>
      <span className="min-w-0"><span className="text-fg">{name(g, e.source)} → {name(g, e.target)}</span> <span className="text-muted">· {EDGE_LABEL[e.type] || e.type}</span>
        <span className="block t-meta">{note}</span></span>
    </li>
  )
  const empty = !removed.length && !added.length
  return (
    <div className="text-xs">
      {empty && <p className="text-fg2 mb-2">The authorization topology is unchanged{changedNodes.length ? '; this strategy acts on credential or service state instead:' : '.'}</p>}
      <ul>
        {removed.map((e) => row('−', e, before, e.on_path ? 'Removed attack relationship — no longer authorized' : 'Removed — no longer authorized', 'text-ok'))}
        {added.map((e) => row('+', e, after, 'New relationship in the predicted configuration', 'text-warn'))}
        {changedNodes.map(({ id, a, b }) => (
          <li key={`n${id}`} className="grid grid-cols-[14px_1fr] gap-2 py-1.5 border-b border-line-subtle last:border-0"><span className="mono text-warn">~</span>
            <span><span className="text-fg">{displayName(a.label)}</span> <span className="text-muted">· {String(b.status).replaceAll('_', ' ')} → {String(a.status).replaceAll('_', ' ')}</span></span></li>
        ))}
        {preserved.map((e) => row('=', e, after, e.attack_edge ? 'Preserved access' : 'Preserved legitimate dependency', 'text-muted'))}
      </ul>
    </div>
  )
}
