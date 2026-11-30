import { AlertOctagon, AlertTriangle, Info } from 'lucide-react'

const STYLE = {
  High: ['bg-bad/15 text-red-300 border-bad/40', AlertOctagon],
  Medium: ['bg-warn/15 text-amber-300 border-warn/40', AlertTriangle],
  Low: ['bg-accent2/15 text-cyan-300 border-accent2/40', Info],
}

export default function SeverityBadge({ severity, score }) {
  const [cls, Icon] = STYLE[severity] || STYLE.Low
  return (
    <span className={`inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-xs font-semibold ${cls}`}>
      <Icon size={12} />{severity}{score !== undefined && <span className="font-normal opacity-80">· {score}</span>}
    </span>
  )
}
