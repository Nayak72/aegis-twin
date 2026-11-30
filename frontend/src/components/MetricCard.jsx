export default function MetricCard({ label, value, icon: Icon, hint, tone = 'text-fg' }) {
  return (
    <div className="bg-card border border-line rounded-xl px-4 py-3 flex items-start justify-between gap-2">
      <div>
        <div className="text-xs text-muted">{label}</div>
        <div className={`text-2xl font-semibold mt-1 tabular-nums ${tone}`}>{value ?? '—'}</div>
        {hint && <div className="text-[11px] text-muted mt-0.5">{hint}</div>}
      </div>
      {Icon && <Icon size={18} className="text-muted mt-0.5" />}
    </div>
  )
}
