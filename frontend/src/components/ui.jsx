import { AlertTriangle, CheckCircle2, CircleHelp, Loader2, MinusCircle, XCircle } from 'lucide-react'
import { useEffect, useState } from 'react'

export function Card({ title, subtitle, actions, children, className = '' }) {
  return (
    <section className={`bg-card border border-line rounded-xl ${className}`}>
      {(title || actions) && (
        <header className="flex items-start justify-between gap-3 px-4 pt-3.5 pb-2">
          <div>
            {title && <h2 className="text-sm font-semibold text-fg">{title}</h2>}
            {subtitle && <p className="text-xs text-muted mt-0.5">{subtitle}</p>}
          </div>
          {actions && <div className="flex gap-2 shrink-0">{actions}</div>}
        </header>
      )}
      <div className="px-4 pb-4 pt-1">{children}</div>
    </section>
  )
}

const VARIANTS = {
  primary: 'bg-accent hover:bg-indigo-500 text-white',
  secondary: 'bg-side hover:bg-slate-800 text-fg border border-line',
  danger: 'bg-bad/90 hover:bg-bad text-white',
  ghost: 'hover:bg-slate-800 text-muted hover:text-fg',
}

export function Button({ variant = 'secondary', loading, icon: Icon, children, className = '', ...props }) {
  return (
    <button {...props} disabled={props.disabled || loading}
      className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-medium transition disabled:opacity-40 disabled:cursor-not-allowed ${VARIANTS[variant]} ${className}`}>
      {loading ? <Loader2 size={15} className="animate-spin" /> : Icon ? <Icon size={15} /> : null}
      {children}
    </button>
  )
}

export function PageHeader({ title, description, children }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3 mb-5">
      <div>
        <h1 className="text-xl font-semibold">{title}</h1>
        {description && <p className="text-sm text-muted mt-1 max-w-3xl">{description}</p>}
      </div>
      <div className="flex flex-wrap gap-2">{children}</div>
    </div>
  )
}

export function Loading({ label = 'Loading…' }) {
  return <div className="flex items-center gap-2 text-muted text-sm py-6 justify-center"><Loader2 size={16} className="animate-spin" />{label}</div>
}

export function EmptyState({ icon: Icon = CircleHelp, title, children }) {
  return (
    <div className="flex flex-col items-center text-center py-8 px-4 text-muted">
      <Icon size={28} className="mb-2 opacity-60" />
      <p className="text-sm font-medium text-fg/80">{title}</p>
      {children && <div className="text-xs mt-1 max-w-md">{children}</div>}
    </div>
  )
}

export function ErrorBox({ error, title = 'Request failed' }) {
  if (!error) return null
  return (
    <div className="rounded-lg border border-bad/40 bg-bad/10 p-3 text-sm text-red-200 flex gap-2">
      <XCircle size={16} className="mt-0.5 shrink-0 text-bad" />
      <div>
        <div className="font-medium">{title}{error.code ? ` (${error.code})` : ''}</div>
        <div className="text-red-200/80">{error.message || String(error)}</div>
      </div>
    </div>
  )
}

const STATUS_STYLE = {
  PASS: ['text-ok border-ok/40 bg-ok/10', CheckCircle2],
  FAIL: ['text-bad border-bad/40 bg-bad/10', XCircle],
  UNKNOWN: ['text-warn border-warn/40 bg-warn/10', CircleHelp],
  NOT_APPLICABLE: ['text-muted border-line bg-side', MinusCircle],
}

export function StatusBadge({ status, label }) {
  const [cls, Icon] = STATUS_STYLE[status] || STATUS_STYLE.UNKNOWN
  return (
    <span className={`inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-xs font-medium ${cls}`}>
      <Icon size={12} />{label || status || 'UNKNOWN'}
    </span>
  )
}

const INCIDENT_STATUS = {
  DETECTED: 'text-warn', ANALYZED: 'text-accent2', SIMULATED: 'text-indigo-300', APPROVED: 'text-indigo-300',
  EXECUTED: 'text-accent2', VERIFIED: 'text-ok', CLOSED: 'text-muted', FAILED: 'text-bad', PARTIALLY_CONTAINED: 'text-warn',
  ROLLED_BACK: 'text-warn',
}
export function IncidentStatus({ status }) {
  return <span className={`text-xs font-semibold tracking-wide ${INCIDENT_STATUS[status] || 'text-muted'}`}>{status}</span>
}

export function Pill({ children, className = '' }) {
  return <span className={`inline-flex items-center rounded-md bg-side border border-line px-1.5 py-0.5 text-[11px] text-muted ${className}`}>{children}</span>
}

export function SourceBadge({ source }) {
  const cls = source === 'live' ? 'text-ok border-ok/40' : source === 'replay' ? 'text-warn border-warn/40' : 'text-accent2 border-accent2/40'
  return <span className={`rounded border px-1.5 py-0.5 text-[11px] font-medium uppercase ${cls}`}>{source}</span>
}

export function ConfirmDialog({ open, title, children, confirmLabel = 'Confirm', danger, onConfirm, onCancel, requireName = true, busy }) {
  const [name, setName] = useState('')
  const [ack, setAck] = useState(false)
  // Every opening starts un-acknowledged: an approval must never be pre-ticked from a previous dialog.
  useEffect(() => { if (open) { setAck(false); setName('') } }, [open])
  if (!open) return null
  const ok = ack && (!requireName || name.trim().length > 0)
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true">
      <div className="w-full max-w-2xl rounded-xl border border-line bg-card shadow-2xl max-h-[90vh] flex flex-col">
        <div className="flex items-center gap-2 px-5 pt-4 pb-2">
          <AlertTriangle size={18} className={danger ? 'text-bad' : 'text-warn'} />
          <h3 className="font-semibold">{title}</h3>
        </div>
        <div className="px-5 pb-3 overflow-auto text-sm text-fg/90 space-y-3">{children}</div>
        <div className="border-t border-line px-5 py-3 space-y-3">
          {requireName && (
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Approver name (recorded with the approval)"
              className="w-full rounded-lg bg-side border border-line px-3 py-1.5 text-sm outline-none focus:border-accent" />
          )}
          <label className="flex items-start gap-2 text-sm text-muted">
            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} className="mt-1" />
            I have reviewed the exact planned changes and targets above and approve this operation.
          </label>
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={() => { setAck(false); onCancel() }}>Cancel</Button>
            <Button variant={danger ? 'danger' : 'primary'} disabled={!ok} loading={busy}
              onClick={() => onConfirm(name.trim())}>{confirmLabel}</Button>
          </div>
        </div>
      </div>
    </div>
  )
}

export function ChangeList({ changes }) {
  if (!changes?.length) return <p className="text-sm text-muted">No configuration changes.</p>
  return (
    <ul className="space-y-2">
      {changes.map((c, i) => (
        <li key={i} className="rounded-lg border border-line bg-side p-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <Pill className="text-accent2">{c.op}</Pill>
            <span className="font-medium text-fg">{c.target}</span>
            {c.policy_name && <span className="mono text-muted">{c.policy_name}</span>}
            {c.access_key_id && <span className="mono text-muted">{c.access_key_id}</span>}
          </div>
          <p className="text-muted mt-1">{c.description}</p>
          {(c.before !== undefined || c.after !== undefined) && (
            <details className="mt-1">
              <summary className="cursor-pointer text-muted hover:text-fg">Show before / after</summary>
              <div className="grid md:grid-cols-2 gap-2 mt-2">
                <JsonBlock label="Before" value={c.before} />
                <JsonBlock label="After" value={c.after} />
              </div>
            </details>
          )}
        </li>
      ))}
    </ul>
  )
}

export function JsonBlock({ label, value }) {
  return (
    <div>
      {label && <div className="text-[11px] uppercase text-muted mb-1">{label}</div>}
      <pre className="mono text-[11px] bg-base border border-line rounded-md p-2 overflow-auto max-h-64 whitespace-pre-wrap">
        {value === null || value === undefined ? '— (absent)' : typeof value === 'string' ? value : JSON.stringify(value, null, 2)}
      </pre>
    </div>
  )
}

export const pct = (v) => (v === null || v === undefined ? 'n/a' : `${Math.round(v * 100)}%`)
export const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString() : '—')
export const fmtClock = (iso) => (iso ? new Date(iso).toLocaleTimeString() : '—')
