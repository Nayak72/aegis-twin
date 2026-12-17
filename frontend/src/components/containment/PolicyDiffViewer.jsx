import { ChevronRight } from 'lucide-react'
import { useMemo, useState } from 'react'
import { CopyButton, SegmentedControl, Tag, cx } from '../ui'

const text = (v) => (v === null || v === undefined ? '' : typeof v === 'string' ? v : JSON.stringify(v, null, 2))

// Line diff (LCS). Policy documents are small, so O(n·m) is fine.
export function lineDiff(a, b) {
  const x = a ? a.split('\n') : []
  const y = b ? b.split('\n') : []
  const dp = Array.from({ length: x.length + 1 }, () => new Array(y.length + 1).fill(0))
  for (let i = x.length - 1; i >= 0; i--) for (let j = y.length - 1; j >= 0; j--) dp[i][j] = x[i] === y[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1])
  const out = []
  let i = 0
  let j = 0
  while (i < x.length && j < y.length) {
    if (x[i] === y[j]) { out.push({ t: '=', l: x[i], a: i + 1, b: j + 1 }); i++; j++ } else if (dp[i + 1][j] >= dp[i][j + 1]) { out.push({ t: '-', l: x[i], a: i + 1 }); i++ } else { out.push({ t: '+', l: y[j], b: j + 1 }); j++ }
  }
  while (i < x.length) { out.push({ t: '-', l: x[i], a: i + 1 }); i++ }
  while (j < y.length) { out.push({ t: '+', l: y[j], b: j + 1 }); j++ }
  return out
}

// Collapse long unchanged runs, keeping `ctx` lines of context around changes.
export function collapse(lines, ctx = 2) {
  const keep = lines.map((l, i) => l.t !== '=' || lines.slice(Math.max(0, i - ctx), i + ctx + 1).some((m) => m.t !== '='))
  const out = []
  let hidden = 0
  lines.forEach((l, i) => { if (keep[i]) { if (hidden) { out.push({ t: '…', n: hidden }); hidden = 0 } out.push(l) } else hidden++ })
  if (hidden) out.push({ t: '…', n: hidden })
  return out
}

const ROW = { '-': 'bg-bad-muted text-fg', '+': 'bg-ok-muted text-fg', '=': 'text-fg2' }

function Unified({ lines }) {
  return lines.map((l, k) => l.t === '…' ? (
    <div key={k} className="px-3 py-0.5 text-muted bg-panel2 select-none">⋯ {l.n} unchanged line{l.n > 1 ? 's' : ''}</div>
  ) : (
    <div key={k} className={cx('grid grid-cols-[34px_34px_16px_1fr] whitespace-pre-wrap break-all', ROW[l.t])}>
      <span className="text-right pr-2 text-disabled select-none">{l.a || ''}</span><span className="text-right pr-2 text-disabled select-none">{l.b || ''}</span>
      <span className="select-none" aria-label={l.t === '-' ? 'removed' : l.t === '+' ? 'added' : undefined}>{l.t === '=' ? ' ' : l.t}</span><span>{l.l}</span>
    </div>
  ))
}

function Split({ lines }) {
  const rows = []
  for (let k = 0; k < lines.length; k++) {
    const l = lines[k]
    if (l.t === '…' || l.t === '=') { rows.push([l, l]); continue }
    if (l.t === '-' && lines[k + 1]?.t === '+') { rows.push([l, lines[k + 1]]); k++; continue }
    rows.push(l.t === '-' ? [l, null] : [null, l])
  }
  const cell = (l, side) => !l ? <div className="bg-panel2/50" /> : l.t === '…' ? <div className="px-3 text-muted bg-panel2">⋯ {l.n}</div> : (
    <div className={cx('grid grid-cols-[34px_14px_1fr] whitespace-pre-wrap break-all', ROW[l.t])}>
      <span className="text-right pr-2 text-disabled select-none">{side === 'a' ? l.a : l.b}</span><span className="select-none">{l.t === '=' ? ' ' : l.t}</span><span>{l.l}</span>
    </div>
  )
  return rows.map(([a, b], k) => <div key={k} className="grid grid-cols-2 divide-x divide-line-subtle">{cell(a, 'a')}{cell(b, 'b')}</div>)
}

export function ChangeDiff({ change, mode, full }) {
  const before = text(change.before)
  const after = text(change.after)
  const lines = useMemo(() => lineDiff(before, after), [before, after])
  const shown = full ? lines : collapse(lines)
  const removed = lines.filter((l) => l.t === '-').length
  const added = lines.filter((l) => l.t === '+').length
  return (
    <div className="mono text-[11.5px] leading-[1.55] border border-line-subtle rounded-md overflow-hidden">
      <div className="flex items-center justify-between gap-2 px-3 h-8 bg-panel2 border-b border-line-subtle text-[11px]">
        <span className="text-muted"><span className="text-bad">−{removed}</span> <span className="text-ok">+{added}</span></span>
        <CopyButton value={after || before} label="Copy resulting policy" />
      </div>
      <div className="overflow-x-auto max-h-[420px] overflow-y-auto">{!before && !after ? <div className="px-3 py-2 text-muted">No document.</div> : mode === 'split' ? <Split lines={shown} /> : <Unified lines={shown} />}</div>
    </div>
  )
}

// Review of the exact backend-planned changes (target, policy, operation, before/after documents).
export default function PolicyDiffViewer({ changes }) {
  const [mode, setMode] = useState('unified')
  const [full, setFull] = useState(false)
  const [open, setOpen] = useState(() => new Set([0]))
  if (!changes?.length) return <p className="text-xs text-muted">No configuration changes.</p>
  const toggle = (i) => setOpen((s) => { const n = new Set(s); n.has(i) ? n.delete(i) : n.add(i); return n })
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <SegmentedControl size="sm" label="Diff layout" value={mode} onChange={setMode} options={[{ value: 'unified', label: 'Unified' }, { value: 'split', label: 'Side by side' }]} />
        <label className="flex items-center gap-1.5 text-xs text-muted cursor-pointer"><input type="checkbox" checked={full} onChange={(e) => setFull(e.target.checked)} className="accent-[var(--accent)]" />Expand full policy</label>
      </div>
      <ul className="space-y-2">
        {changes.map((c, i) => (
          <li key={i} className="border border-line rounded-lg bg-panel">
            <button type="button" onClick={() => toggle(i)} aria-expanded={open.has(i)} className="w-full flex flex-wrap items-center gap-2 px-3 py-2.5 text-left text-xs">
              <ChevronRight size={13} className={cx('text-muted', open.has(i) && 'rotate-90')} aria-hidden />
              <Tag mono>{c.op}</Tag><span className="mono text-fg">{c.target}</span>{(c.role || c.policy_name) && <span className="mono text-muted">{c.role || c.policy_name}</span>}
              <span className="basis-full pl-5 text-muted">{c.description}</span>
            </button>
            {open.has(i) && <div className="px-3 pb-3"><ChangeDiff change={c} mode={mode} full={full} /></div>}
          </li>
        ))}
      </ul>
    </div>
  )
}
