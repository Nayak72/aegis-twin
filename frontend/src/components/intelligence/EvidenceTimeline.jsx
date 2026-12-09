import { ChevronRight } from 'lucide-react'
import { Fragment, useMemo, useState } from 'react'
import { DataSource, EmptyState, JsonBlock, Mono, SegmentedControl, cx, fmtClock, fmtTime } from '../ui'

const OUTCOME = { success: 'text-fg2', denied: 'text-bad', failure: 'text-warn' }

// Chronological evidence table with expansion (raw normalized event), sorting and outcome filtering.
export default function EvidenceTimeline({ events, related = new Set(), empty = 'No events.', pageSize = 50 }) {
  const [open, setOpen] = useState(null)
  const [order, setOrder] = useState('asc')
  const [filter, setFilter] = useState('all')
  const [limit, setLimit] = useState(pageSize)
  const rows = useMemo(() => {
    let r = [...(events || [])]
    if (filter !== 'all') r = r.filter((e) => (filter === 'evidence' ? related.has(e.event_id) : e.outcome === filter))
    r.sort((a, b) => (order === 'asc' ? 1 : -1) * String(a.event_time).localeCompare(String(b.event_time)))
    return r
  }, [events, filter, order, related])
  if (!events?.length) return <EmptyState title={empty} compact />
  return (
    <div className="min-w-0">
      <div className="flex flex-wrap items-center gap-2 mb-2">
        <SegmentedControl size="sm" label="Filter events" value={filter} onChange={setFilter}
          options={[{ value: 'all', label: 'All' }, ...(related.size ? [{ value: 'evidence', label: 'Detection evidence' }] : []), { value: 'success', label: 'Succeeded' }, { value: 'denied', label: 'Denied' }]} />
        <button type="button" className="text-xs text-muted hover:text-fg2 ml-auto" onClick={() => setOrder(order === 'asc' ? 'desc' : 'asc')}>
          {order === 'asc' ? 'Oldest first' : 'Newest first'}</button>
      </div>
      <div className="overflow-x-auto border border-line-subtle rounded-md">
        <table className="w-full text-xs">
          <thead className="text-muted text-left bg-panel2"><tr>
            <th className="w-6" /><th scope="col" className="py-2 pr-3 font-medium">Time</th><th scope="col" className="pr-3 font-medium">Service</th>
            <th scope="col" className="pr-3 font-medium">Operation</th><th scope="col" className="pr-3 font-medium">Actor</th>
            <th scope="col" className="pr-3 font-medium hidden lg:table-cell">Target</th><th scope="col" className="pr-3 font-medium">Outcome</th>
            <th scope="col" className="pr-3 font-medium hidden md:table-cell">Relevance</th><th scope="col" className="pr-3 font-medium">Source</th>
          </tr></thead>
          <tbody>
            {rows.slice(0, limit).map((e) => (
              <Fragment key={e.event_id}>
                <tr className={cx('border-t border-line-subtle hover:bg-hover/60 cursor-pointer', open === e.event_id && 'bg-hover/60')} onClick={() => setOpen(open === e.event_id ? null : e.event_id)}>
                  <td className="pl-2"><button type="button" aria-expanded={open === e.event_id} aria-label="Show raw event" className="text-muted"><ChevronRight size={13} className={open === e.event_id ? 'rotate-90' : ''} /></button></td>
                  <td className="py-1.5 pr-3 mono whitespace-nowrap text-fg2" title={fmtTime(e.event_time)}>{fmtClock(e.event_time)}</td>
                  <td className="pr-3 text-fg2">{e.service}</td>
                  <td className="pr-3 font-medium mono">{e.event_name}</td>
                  <td className="pr-3"><span className="mono">{e.actor_identity || 'unknown'}</span>{e.session_name && <span className="text-muted"> ({e.session_name})</span>}</td>
                  <td className="pr-3 hidden lg:table-cell mono text-fg2 max-w-[260px] truncate">{(e.target_resources || []).join(', ') || '—'}</td>
                  <td className={cx('pr-3 font-medium', OUTCOME[e.outcome])}>{e.outcome}{e.error_code ? ` · ${e.error_code}` : ''}</td>
                  <td className="pr-3 hidden md:table-cell">{related.has(e.event_id) ? <span className="text-bad">Detection evidence</span> : <span className="text-muted">{e.classification || 'Context'}</span>}</td>
                  <td className="pr-3"><DataSource source={e.data_source} /></td>
                </tr>
                {open === e.event_id && (
                  <tr className="bg-bg"><td colSpan={9} className="p-3">
                    <div className="grid md:grid-cols-[220px_1fr] gap-3">
                      <dl className="text-xs space-y-1">
                        <div><dt className="t-meta">Event ID</dt><dd><Mono copy>{e.event_id}</Mono></dd></div>
                        {e.source_ip && <div><dt className="t-meta">Source IP</dt><dd><Mono copy>{e.source_ip}</Mono></dd></div>}
                        <div><dt className="t-meta">Event time</dt><dd className="mono">{e.event_time}</dd></div>
                      </dl>
                      <JsonBlock label="Normalized event" value={e.normalized || e} maxHeight={240} />
                    </div>
                  </td></tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length > limit && <button type="button" className="mt-2 text-xs text-fg2 hover:text-fg" onClick={() => setLimit(limit + pageSize)}>Show {Math.min(pageSize, rows.length - limit)} more of {rows.length - limit}</button>}
    </div>
  )
}
