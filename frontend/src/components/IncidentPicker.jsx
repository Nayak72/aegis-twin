import { useEffect } from 'react'
import { useApi } from '../hooks/usePolling'
import { api } from '../api/client'
import { useApp } from '../context/AppContext'

export default function IncidentPicker({ filter, allowNone = false, noneLabel = 'No incident (normal environment)' }) {
  const { selectedIncident, setSelectedIncident, tick } = useApp()
  const { data } = useApi(() => api.incidents(), [tick], 5000)
  const items = (data || []).filter((i) => !filter || filter(i))
  // Drop a remembered selection that no longer exists (e.g. database reset), instead of loading forever.
  useEffect(() => {
    if (data && selectedIncident && !data.some((i) => i.id === selectedIncident)) setSelectedIncident(null)
  }, [data, selectedIncident, setSelectedIncident])
  return (
    <select value={selectedIncident || ''} onChange={(e) => setSelectedIncident(e.target.value ? Number(e.target.value) : null)}
      className="rounded-lg bg-card border border-line px-3 py-1.5 text-sm max-w-md outline-none focus:border-accent" aria-label="Select incident">
      <option value="">{allowNone ? noneLabel : 'Select an incident…'}</option>
      {items.map((i) => <option key={i.id} value={i.id}>#{i.id} · {i.severity} · {i.title} · {i.status}</option>)}
    </select>
  )
}
