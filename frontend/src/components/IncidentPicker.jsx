import { useEffect, useState } from 'react'
import { useApi } from '../hooks/usePolling'
import { api } from '../api/client'
import { useApp } from '../context/AppContext'

const SCENARIO_NO = { excessive_s3_access: 1, risky_role_assumption: 2, unauthorized_lambda_permission: 3, abnormal_data_collection: 4 }

export function incidentLabel(i) {
  const sc = SCENARIO_NO[i.scenario_id] ? `Scenario ${SCENARIO_NO[i.scenario_id]} · ` : ''
  const replay = (i.data_sources || []).includes('replay') ? ' (replay)' : ''
  return `#${i.id} · ${sc}${i.severity} · ${i.title}${replay} · ${i.status}`
}

// Closed incidents are hidden by default so the list shows what still needs attention.
export default function IncidentPicker({ filter, allowNone = false, noneLabel = 'No incident (normal environment)' }) {
  const { selectedIncident, setSelectedIncident, tick } = useApp()
  const [showClosed, setShowClosed] = useState(false)
  const { data } = useApi(() => api.incidents(), [tick], 5000)
  const items = (data || []).filter((i) => (!filter || filter(i)) && (showClosed || i.status !== 'CLOSED' || i.id === selectedIncident))
  const hidden = (data || []).filter((i) => i.status === 'CLOSED').length
  // Drop a remembered selection that no longer exists (e.g. database reset), instead of loading forever.
  useEffect(() => {
    if (data && selectedIncident && !data.some((i) => i.id === selectedIncident)) setSelectedIncident(null)
  }, [data, selectedIncident, setSelectedIncident])
  return (
    <div className="flex items-center gap-2">
      <select value={selectedIncident || ''} onChange={(e) => setSelectedIncident(e.target.value ? Number(e.target.value) : null)}
        className="rounded-lg bg-card border border-line px-3 py-1.5 text-sm max-w-xl outline-none focus:border-accent" aria-label="Select incident">
        <option value="">{allowNone ? noneLabel : 'Select an incident…'}</option>
        {items.map((i) => <option key={i.id} value={i.id}>{incidentLabel(i)}</option>)}
      </select>
      {hidden > 0 && (
        <label className="text-xs text-muted flex items-center gap-1 whitespace-nowrap">
          <input type="checkbox" checked={showClosed} onChange={(e) => setShowClosed(e.target.checked)} />show {hidden} closed
        </label>
      )}
    </div>
  )
}
