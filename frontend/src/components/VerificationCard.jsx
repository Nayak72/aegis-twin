import { StatusBadge } from './ui'

export default function VerificationCard({ title, status, children, icon: Icon }) {
  const border = { PASS: 'border-ok/40', FAIL: 'border-bad/50', UNKNOWN: 'border-warn/40' }[status] || 'border-line'
  return (
    <div className={`rounded-xl border ${border} bg-card p-3.5`}>
      <div className="flex items-center justify-between gap-2 mb-2">
        <div className="flex items-center gap-2 text-sm font-semibold">{Icon && <Icon size={15} className="text-muted" />}{title}</div>
        <StatusBadge status={status} />
      </div>
      <div className="text-xs text-muted space-y-1">{children}</div>
    </div>
  )
}
