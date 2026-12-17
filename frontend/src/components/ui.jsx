// Obsidian UI primitives. Small, composable, token-driven; pages never repeat long class strings.
import { AlertCircle, Check, CircleSlash, Copy, Loader2 } from 'lucide-react'
import { useCallback, useEffect, useId, useRef, useState } from 'react'

const cx = (...c) => c.filter(Boolean).join(' ')
export { cx }

// ------------------------------------------------------------------ formatting
export const pct = (v) => (v === null || v === undefined ? 'n/a' : `${Math.round(v * 100)}%`)
export const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) : '—')
export const fmtClock = (iso) => (iso ? new Date(iso).toLocaleTimeString(undefined, { hour12: false }) : '—')
export const humanize = (s) => (s ? String(s).replaceAll('_', ' ').toLowerCase().replace(/^./, (c) => c.toUpperCase()) : '')

// ------------------------------------------------------------------ buttons
const BTN = {
  primary: 'bg-accent-strong text-white hover:bg-accent border border-transparent',
  secondary: 'bg-raised text-fg border border-line hover:bg-hover hover:border-line-strong',
  ghost: 'text-fg2 hover:text-fg hover:bg-hover border border-transparent',
  danger: 'bg-bad-muted text-bad border border-bad/40 hover:bg-bad/20',
}
export function Button({ variant = 'secondary', size = 'md', loading, icon: Icon, children, className, ...props }) {
  return (
    <button type="button" {...props} disabled={props.disabled || loading} aria-busy={loading || undefined}
      className={cx('inline-flex items-center justify-center gap-1.5 rounded-md font-medium whitespace-nowrap select-none transition-colors transition-std',
        'disabled:opacity-45 disabled:cursor-not-allowed active:translate-y-px',
        size === 'sm' ? 'h-7 px-2.5 text-xs' : 'h-8 px-3 text-[13px]', BTN[variant], className)}>
      {loading ? <Loader2 size={14} className="animate-spin" aria-hidden /> : Icon ? <Icon size={14} aria-hidden /> : null}
      {children}
    </button>
  )
}

export function IconButton({ icon: Icon, label, active, className, size = 28, ...props }) {
  return (
    <Tooltip label={label}>
      <button type="button" aria-label={label} aria-pressed={active ?? undefined} {...props}
        style={{ width: size, height: size }}
        className={cx('inline-flex items-center justify-center rounded-md text-fg2 transition-colors transition-std hover:bg-hover hover:text-fg disabled:opacity-40',
          active && 'bg-accent-muted text-accent', className)}>
        <Icon size={15} aria-hidden />
      </button>
    </Tooltip>
  )
}

export function Tooltip({ label, children, side = 'bottom', align = 'center' }) {
  if (!label) return children
  return (
    <span className="relative inline-flex group/tt">
      {children}
      <span role="tooltip" className={cx('pointer-events-none absolute z-50 whitespace-nowrap invisible group-hover/tt:visible group-focus-within/tt:visible',
        align === 'end' ? 'right-0' : align === 'start' ? 'left-0' : 'left-1/2 -translate-x-1/2', 'rounded-md border border-line bg-raised px-2 py-1 text-[11px] text-fg shadow-lg',
        'opacity-0 transition-opacity transition-std group-hover/tt:opacity-100 group-focus-within/tt:opacity-100', side === 'top' ? 'bottom-full mb-1.5' : 'top-full mt-1.5')}>
        {label}
      </span>
    </span>
  )
}

// ------------------------------------------------------------------ layout
export function PageHeader({ title, subtitle, children, eyebrow }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3 mb-5">
      <div className="min-w-0">
        {eyebrow && <div className="t-meta mb-1">{eyebrow}</div>}
        <h1 className="t-title">{title}</h1>
        {subtitle && <p className="text-fg2 mt-1 max-w-3xl">{subtitle}</p>}
      </div>
      {children && <div className="flex flex-wrap items-center gap-2">{children}</div>}
    </div>
  )
}

export function Panel({ title, meta, actions, children, className, bodyClassName, flush, as: As = 'section' }) {
  return (
    <As className={cx('rounded-lg border border-line bg-panel min-w-0', className)}>
      {(title || actions) && (
        <header className="flex items-center justify-between gap-3 px-4 h-11 border-b border-line-subtle">
          <div className="flex items-baseline gap-2 min-w-0">
            {title && <h2 className="t-h3 truncate">{title}</h2>}
            {meta && <span className="t-meta truncate">{meta}</span>}
          </div>
          {actions && <div className="flex items-center gap-1.5 shrink-0">{actions}</div>}
        </header>
      )}
      <div className={cx(!flush && 'p-4', bodyClassName)}>{children}</div>
    </As>
  )
}

export function SectionTitle({ children, meta, actions, className }) {
  return (
    <div className={cx('flex items-center justify-between gap-3 mb-2', className)}>
      <div className="flex items-baseline gap-2"><h2 className="t-h3">{children}</h2>{meta && <span className="t-meta">{meta}</span>}</div>
      {actions}
    </div>
  )
}

export function Separator({ vertical, className }) {
  return <div role="separator" aria-orientation={vertical ? 'vertical' : 'horizontal'} className={cx(vertical ? 'w-px self-stretch bg-line' : 'h-px w-full bg-line', className)} />
}

// ------------------------------------------------------------------ status
const TONES = {
  ok: ['bg-ok', 'text-ok'], warn: ['bg-warn', 'text-warn'], bad: ['bg-bad', 'text-bad'], info: ['bg-info', 'text-info'],
  accent: ['bg-accent', 'text-accent'], neutral: ['bg-muted', 'text-fg2'], off: ['bg-disabled', 'text-muted'],
}
export function StatusDot({ tone = 'neutral', children, className, pulse }) {
  const [dot, text] = TONES[tone] || TONES.neutral
  return (
    <span className={cx('inline-flex items-center gap-1.5 text-xs font-medium', text, className)}>
      <span aria-hidden className={cx('w-1.5 h-1.5 rounded-full shrink-0', dot, pulse && 'animate-pulse')} />
      <span className={tone === 'neutral' ? 'text-fg2' : ''}>{children}</span>
    </span>
  )
}

const LIFECYCLE = {
  READY: ['neutral', 'Ready'], SETTING_UP: ['info', 'Setting up'], WAITING_FOR_EVIDENCE: ['warn', 'Awaiting evidence'],
  DETECTED: ['bad', 'Detected'], ANALYZED: ['info', 'Analyzed'], SIMULATED: ['info', 'Simulated'], APPROVED: ['accent', 'Approved'],
  REMEDIATING: ['info', 'Remediating'], REMEDIATED: ['info', 'Remediated · unverified'], VERIFIED: ['ok', 'Verified'],
  PARTIALLY_CONTAINED: ['warn', 'Partially contained'], FAILED: ['bad', 'Failed'], ROLLED_BACK: ['warn', 'Rolled back'], RESET: ['off', 'Reset'],
}
export const lifecycleTone = (s) => (LIFECYCLE[s] || LIFECYCLE.READY)[0]
export const lifecycleLabel = (s) => (LIFECYCLE[s] || [null, humanize(s) || 'Ready'])[1]
export function LifecycleStatus({ status, className }) {
  return <StatusDot tone={lifecycleTone(status)} className={className}>{lifecycleLabel(status)}</StatusDot>
}

const RESULT = { PASS: ['ok', Check, 'Pass'], FAIL: ['bad', AlertCircle, 'Fail'], UNKNOWN: ['warn', AlertCircle, 'Unknown'],
  NOT_APPLICABLE: ['neutral', CircleSlash, 'Not applicable'], PENDING: ['off', CircleSlash, 'Pending'] }
export function ResultBadge({ status, label }) {
  const [tone, Icon, text] = RESULT[status] || RESULT.UNKNOWN
  const [, color] = TONES[tone]
  return <span className={cx('inline-flex items-center gap-1 text-xs font-medium', color)}><Icon size={13} aria-hidden />{label || text}</span>
}

export function Tag({ children, className, mono }) {
  return <span className={cx('inline-flex items-center rounded-sm border border-line bg-panel2 px-1.5 h-5 text-[11px] text-fg2 whitespace-nowrap', mono && 'mono', className)}>{children}</span>
}

export function DataSource({ source }) {
  const map = { live: ['ok', 'Live'], replay: ['warn', 'Replay'], fixture: ['info', 'Fixture'] }
  const [tone, label] = map[source] || ['neutral', source || 'unknown']
  return <StatusDot tone={tone}>{label}</StatusDot>
}

// ------------------------------------------------------------------ metrics
export function Metric({ label, value, hint, tone }) {
  return (
    <div className="min-w-0 px-4 py-3 max-sm:pl-0">
      <div className="t-meta truncate">{label}</div>
      <div className={cx('t-metric mt-1 truncate', tone && TONES[tone]?.[1])}>{value ?? '—'}</div>
      {hint && <div className="t-meta mt-0.5 truncate">{hint}</div>}
    </div>
  )
}
export function MetricStrip({ items, className }) {
  return (
    <div className={cx('grid grid-cols-2 sm:grid-cols-none sm:grid-flow-col sm:auto-cols-fr border-y border-line', className)} role="list">
      {items.map((m) => <div role="listitem" key={m.label} className="min-w-0 sm:border-l sm:first:border-l-0 border-line [&>div]:sm:first:pl-0"><Metric {...m} /></div>)}
    </div>
  )
}

export function Bar({ value, tone = 'neutral', label }) {
  const v = Math.max(0, Math.min(1, value ?? 0))
  return (
    <span className="inline-flex items-center gap-2 w-full" aria-label={label}>
      <span className="h-1 flex-1 rounded-full bg-raised overflow-hidden min-w-8"><span className={cx('block h-full rounded-full', TONES[tone][0])} style={{ width: `${v * 100}%` }} /></span>
    </span>
  )
}

// ------------------------------------------------------------------ tabs / segmented
function useRovingKeys(values, value, onChange) {
  return (e) => {
    const i = values.indexOf(value)
    const next = e.key === 'ArrowRight' ? values[(i + 1) % values.length] : e.key === 'ArrowLeft' ? values[(i - 1 + values.length) % values.length]
      : e.key === 'Home' ? values[0] : e.key === 'End' ? values[values.length - 1] : null
    if (next) { e.preventDefault(); onChange(next); e.currentTarget.querySelector(`[data-value="${next}"]`)?.focus() }
  }
}

export function Tabs({ tabs, value, onChange, label = 'Tabs', className }) {
  const keys = useRovingKeys(tabs.map((t) => t.value), value, onChange)
  return (
    <div role="tablist" aria-label={label} onKeyDown={keys} className={cx('flex items-center gap-4 border-b border-line', className)}>
      {tabs.map((t) => (
        <button key={t.value} role="tab" data-value={t.value} aria-selected={value === t.value} tabIndex={value === t.value ? 0 : -1}
          onClick={() => onChange(t.value)}
          className={cx('relative h-9 text-[13px] font-medium transition-colors transition-std -mb-px border-b-2',
            value === t.value ? 'text-fg border-accent' : 'text-muted border-transparent hover:text-fg2')}>
          {t.label}{t.count != null && <span className="ml-1.5 t-meta num">{t.count}</span>}
        </button>
      ))}
    </div>
  )
}

export function SegmentedControl({ options, value, onChange, label, size = 'md' }) {
  const keys = useRovingKeys(options.map((o) => o.value), value, onChange)
  return (
    <div role="radiogroup" aria-label={label} onKeyDown={keys} className="inline-flex items-center rounded-md border border-line bg-panel2 p-0.5">
      {options.map((o) => (
        <button key={o.value} role="radio" data-value={o.value} aria-checked={value === o.value} tabIndex={value === o.value ? 0 : -1}
          onClick={() => onChange(o.value)} title={o.hint}
          className={cx('rounded-[5px] font-medium transition-colors transition-std whitespace-nowrap', size === 'sm' ? 'h-6 px-2 text-[11px]' : 'h-7 px-2.5 text-xs',
            value === o.value ? 'bg-selected text-fg' : o.dim ? 'text-disabled hover:text-fg2' : 'text-muted hover:text-fg')}>
          {o.label}
        </button>
      ))}
    </div>
  )
}

// ------------------------------------------------------------------ states
export function Skeleton({ className, style }) { return <div aria-hidden className={cx('skeleton', className)} style={style} /> }
export function SkeletonRows({ rows = 4, className }) {
  return <div className={cx('space-y-2', className)} aria-busy="true" aria-label="Loading">{Array.from({ length: rows }, (_, i) => <Skeleton key={i} className="h-7" style={{ width: `${92 - (i % 3) * 11}%` }} />)}</div>
}
export function Loading({ label = 'Loading' }) {
  return <div className="flex items-center gap-2 text-muted text-xs py-6 justify-center" role="status"><Loader2 size={14} className="animate-spin" aria-hidden />{label}</div>
}

export function EmptyState({ icon: Icon, title, children, action, compact }) {
  return (
    <div className={cx('flex flex-col items-start text-left', compact ? 'py-4' : 'py-10 px-2 max-w-md')}>
      {Icon && <Icon size={20} className="text-muted mb-3" aria-hidden />}
      <p className="text-[13px] font-medium text-fg">{title}</p>
      {children && <div className="text-xs text-muted mt-1 leading-relaxed">{children}</div>}
      {action && <div className="mt-3">{action}</div>}
    </div>
  )
}

export function ErrorState({ error, title = 'Request failed', stale, action }) {
  if (!error) return null
  return (
    <div role="alert" className="rounded-md border border-bad/35 bg-bad-muted px-3 py-2.5 text-xs flex gap-2.5">
      <AlertCircle size={14} className="mt-0.5 shrink-0 text-bad" aria-hidden />
      <div className="min-w-0">
        <div className="font-medium text-fg">{title}{error.code && error.code !== 'http_error' ? <span className="mono text-muted"> · {error.code}</span> : null}</div>
        <div className="text-fg2 mt-0.5 break-words">{error.message || String(error)}</div>
        {stale && <div className="text-muted mt-0.5">Showing the last data received; it may be out of date.</div>}
        {action && <div className="mt-2">{action}</div>}
      </div>
    </div>
  )
}
export const ErrorBox = ErrorState

export function Notice({ tone = 'warn', title, children, className }) {
  const cls = { warn: 'border-warn/35 bg-warn-muted', info: 'border-info/35 bg-info-muted', bad: 'border-bad/35 bg-bad-muted', ok: 'border-ok/35 bg-ok-muted' }[tone]
  return (
    <div role="status" className={cx('rounded-md border px-3 py-2 text-xs', cls, className)}>
      {title && <span className={cx('font-medium mr-1', TONES[tone][1])}>{title}</span>}<span className="text-fg2">{children}</span>
    </div>
  )
}

// ------------------------------------------------------------------ technical text
export function CopyButton({ value, label = 'Copy' }) {
  const [done, setDone] = useState(false)
  const copy = async () => {
    try { await navigator.clipboard.writeText(typeof value === 'string' ? value : JSON.stringify(value, null, 2)); setDone(true); setTimeout(() => setDone(false), 1200) } catch { /* clipboard unavailable */ }
  }
  return <IconButton icon={done ? Check : Copy} label={done ? 'Copied' : label} onClick={copy} size={24} />
}

export function Mono({ children, copy, className }) {
  return (
    <span className={cx('inline-flex items-center gap-1 min-w-0 max-w-full', className)}>
      <span className="mono text-fg2 break-all">{children}</span>
      {copy && <CopyButton value={String(children)} label="Copy value" />}
    </span>
  )
}

export function JsonBlock({ label, value, maxHeight = 280 }) {
  const text = value === null || value === undefined ? '— (absent)' : typeof value === 'string' ? value : JSON.stringify(value, null, 2)
  return (
    <div className="min-w-0">
      {label && <div className="flex items-center justify-between mb-1"><span className="t-label">{label}</span><CopyButton value={text} /></div>}
      <pre className="mono text-[11.5px] leading-relaxed text-fg2 bg-bg border border-line-subtle rounded-md p-2.5 overflow-auto whitespace-pre-wrap break-all" style={{ maxHeight }}>{text}</pre>
    </div>
  )
}

export function Kbd({ children }) {
  return <kbd className="mono text-[10px] text-muted border border-line rounded-sm px-1 py-px bg-panel2">{children}</kbd>
}

// ------------------------------------------------------------------ dialog
const FOCUSABLE = 'button:not([disabled]), [href], input:not([disabled]), select, textarea, [tabindex]:not([tabindex="-1"])'

export function Dialog({ open, onClose, title, children, footer, width = 640, icon: Icon, tone }) {
  const ref = useRef(null)
  const titleId = useId()
  const restore = useRef(null)
  useEffect(() => {
    if (!open) return undefined
    restore.current = document.activeElement
    const t = setTimeout(() => (ref.current?.querySelector('[data-autofocus]') || ref.current?.querySelector(FOCUSABLE))?.focus(), 10)
    return () => { clearTimeout(t); restore.current?.focus?.() }
  }, [open])
  const onKey = useCallback((e) => {
    if (e.key === 'Escape') { e.stopPropagation(); onClose?.() }
    if (e.key !== 'Tab' || !ref.current) return
    const els = [...ref.current.querySelectorAll(FOCUSABLE)]
    if (!els.length) return
    const [first, last] = [els[0], els[els.length - 1]]
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus() } else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus() }
  }, [onClose])
  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex items-start sm:items-center justify-center p-3 sm:p-6 bg-black/55 fade-enter" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose?.() }}>
      <div ref={ref} role="dialog" aria-modal="true" aria-labelledby={titleId} onKeyDown={onKey}
        className="pop-enter w-full rounded-xl border border-line bg-panel shadow-2xl max-h-[88vh] flex flex-col" style={{ maxWidth: width }}>
        <div className="flex items-center gap-2 px-5 h-12 border-b border-line-subtle shrink-0">
          {Icon && <Icon size={15} className={tone ? TONES[tone][1] : 'text-muted'} aria-hidden />}
          <h3 id={titleId} className="t-h3 truncate">{title}</h3>
        </div>
        <div className="px-5 py-4 overflow-auto text-[13px] text-fg2 space-y-3">{children}</div>
        {footer && <div className="border-t border-line-subtle px-5 py-3 shrink-0">{footer}</div>}
      </div>
    </div>
  )
}

// Explicit human authorisation: a name (where required) and an acknowledgement, never pre-filled.
export function ConfirmDialog({ open, title, children, confirmLabel = 'Confirm', danger, onConfirm, onCancel, requireName = true, busy, icon, width, blocked }) {
  const [name, setName] = useState('')
  const [ack, setAck] = useState(false)
  const id = useId()
  useEffect(() => { if (!open) { setAck(false); setName('') } }, [open])
  const ok = !blocked && ack && (!requireName || name.trim().length > 0)
  return (
    <Dialog open={open} onClose={onCancel} title={title} icon={icon} tone={danger ? 'bad' : 'accent'} width={width}
      footer={
        <div className="space-y-3">
          {requireName && (
            <div>
              <label htmlFor={`${id}-n`} className="t-label">Approver</label>
              <input id={`${id}-n`} data-autofocus value={name} onChange={(e) => setName(e.target.value)} placeholder="Name recorded with this approval"
                className="mt-1 w-full h-8 rounded-md bg-panel2 border border-line px-2.5 text-[13px] outline-none focus:border-accent-border" />
            </div>
          )}
          <label className="flex items-start gap-2 text-xs text-fg2 cursor-pointer">
            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} className="mt-0.5 accent-[var(--accent)]" />
            I have reviewed the exact planned changes and targets above and authorise this operation.
          </label>
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={onCancel}>Cancel</Button>
            <Button variant={danger ? 'danger' : 'primary'} disabled={!ok} loading={busy} onClick={() => onConfirm(name.trim())}>{confirmLabel}</Button>
          </div>
        </div>
      }>
      {children}
    </Dialog>
  )
}

// Compact change list for previews (run / reset / rollback). Full policy review uses PolicyDiffViewer.
export function ChangeList({ changes }) {
  if (!changes?.length) return <p className="text-xs text-muted">No configuration changes.</p>
  return (
    <ul className="divide-y divide-line-subtle border border-line-subtle rounded-md">
      {changes.map((c, i) => (
        <li key={i} className="px-3 py-2 text-xs">
          <div className="flex flex-wrap items-center gap-2"><Tag mono>{c.op}</Tag><span className="mono text-fg">{c.target}</span>{c.policy_name && <span className="mono text-muted">{c.policy_name}</span>}</div>
          {c.description && <p className="text-muted mt-1">{c.description}</p>}
        </li>
      ))}
    </ul>
  )
}
