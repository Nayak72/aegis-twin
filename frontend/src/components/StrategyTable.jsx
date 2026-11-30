import { CheckCircle2, Star } from 'lucide-react'
import { pct } from './ui'

export default function StrategyTable({ strategies, selected, onSelect }) {
  return (
    <div className="overflow-auto">
      <table className="w-full text-sm">
        <thead className="text-muted text-left text-xs">
          <tr className="border-b border-line">
            <th className="py-2 pr-3 font-medium">Strategy</th><th className="pr-3 font-medium text-right">Risk reduction</th>
            <th className="pr-3 font-medium text-right">Disruption</th><th className="pr-3 font-medium">Remaining critical assets</th>
            <th className="pr-3 font-medium text-right">Score S</th><th className="font-medium">Applicability</th>
          </tr>
        </thead>
        <tbody>
          {strategies.map((s) => {
            const r = s.result
            const isSel = selected === r.strategy_id
            return (
              <tr key={s.id} onClick={() => onSelect?.(r.strategy_id)}
                className={`border-b border-line/60 cursor-pointer ${isSel ? 'bg-accent/10' : 'hover:bg-side/60'} ${!s.applicable ? 'opacity-60' : ''}`}>
                <td className="py-2 pr-3">
                  <div className="flex items-center gap-1.5 font-medium">
                    {s.recommended && <Star size={13} className="text-warn fill-warn" aria-label="recommended" />}
                    {r.title}
                  </div>
                  <div className="text-[11px] text-muted">{r.type}{r.simulation_only ? ' · simulation-only' : ''}</div>
                </td>
                <td className="pr-3 text-right tabular-nums">{pct(s.risk_reduction)}</td>
                <td className="pr-3 text-right tabular-nums">{s.applicable ? pct(s.disruption) : 'n/a'}</td>
                <td className="pr-3 text-xs">{r.critical_after == null ? 'n/a' : r.critical_after.length ? <span className="text-bad">{r.critical_after.join(', ')}</span> : <span className="text-ok flex items-center gap-1"><CheckCircle2 size={12} />none</span>}</td>
                <td className="pr-3 text-right tabular-nums">{s.score == null ? 'n/a' : s.score.toFixed(2)}</td>
                <td className="text-xs">{s.applicable ? (r.complete_containment ? <span className="text-ok">complete containment</span> : r.simulation_only ? <span className="text-muted">baseline only</span> : <span className="text-warn">partial</span>) : <span className="text-muted">{r.inapplicable_reason}</span>}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
