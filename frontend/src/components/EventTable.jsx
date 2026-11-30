import { EmptyState, SourceBadge, fmtTime } from './ui'
import { Inbox } from 'lucide-react'

const OUTCOME = { success: 'text-ok', denied: 'text-bad', failure: 'text-warn' }

export default function EventTable({ events, compact = false }) {
  if (!events?.length) return <EmptyState icon={Inbox} title="No security events yet">Run a controlled scenario or replay a dataset.</EmptyState>
  return (
    <div className="overflow-auto">
      <table className="w-full text-xs">
        <thead className="text-muted text-left">
          <tr className="border-b border-line">
            <th className="py-2 pr-3 font-medium">Timestamp</th><th className="pr-3 font-medium">Service</th><th className="pr-3 font-medium">Event</th>
            <th className="pr-3 font-medium">Actor</th>{!compact && <th className="pr-3 font-medium">Target</th>}
            {!compact && <th className="pr-3 font-medium">Source IP</th>}<th className="pr-3 font-medium">Outcome</th>
            <th className="pr-3 font-medium">Source</th>{!compact && <th className="font-medium">Label</th>}
          </tr>
        </thead>
        <tbody>
          {events.map((e) => (
            <tr key={e.event_id} className="border-b border-line/60 hover:bg-side/60">
              <td className="py-1.5 pr-3 whitespace-nowrap text-muted">{fmtTime(e.event_time)}</td>
              <td className="pr-3">{e.service}</td>
              <td className="pr-3 font-medium">{e.event_name}</td>
              <td className="pr-3">{e.actor_identity || <span className="text-muted">unknown</span>}{e.session_name && <span className="text-muted"> ({e.session_name})</span>}</td>
              {!compact && <td className="pr-3">{(e.target_resources || []).join(', ') || '—'}</td>}
              {!compact && <td className="pr-3 mono">{e.source_ip || '—'}</td>}
              <td className={`pr-3 font-medium ${OUTCOME[e.outcome] || ''}`}>{e.outcome}{e.error_code ? ` (${e.error_code})` : ''}</td>
              <td className="pr-3"><SourceBadge source={e.data_source} /></td>
              {!compact && <td className="text-muted">{e.classification || '—'}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
