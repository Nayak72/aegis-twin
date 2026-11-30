import { createContext, useCallback, useContext, useEffect, useState } from 'react'
import { api } from '../api/client'

const AppContext = createContext(null)

// Small shared state: backend status (polled), selected incident and strategy, toast messages.
export function AppProvider({ children }) {
  const [status, setStatus] = useState(null)
  const [statusError, setStatusError] = useState(null)
  const [selectedIncident, setSelectedIncidentState] = useState(() => Number(localStorage.getItem('aegis.incident')) || null)
  const [selectedStrategy, setSelectedStrategyState] = useState(() => localStorage.getItem('aegis.strategy') || null)
  const [toasts, setToasts] = useState([])
  const [tick, setTick] = useState(0) // bump to tell pages to refetch

  const refreshStatus = useCallback(async () => {
    try {
      setStatus(await api.status())
      setStatusError(null)
    } catch (e) {
      setStatusError(e)
    }
  }, [])

  useEffect(() => {
    refreshStatus()
    const t = setInterval(refreshStatus, 4000)
    return () => clearInterval(t)
  }, [refreshStatus])

  const setSelectedIncident = useCallback((id) => {
    setSelectedIncidentState(id)
    if (id) localStorage.setItem('aegis.incident', id); else localStorage.removeItem('aegis.incident')
  }, [])
  const setSelectedStrategy = useCallback((id) => {
    setSelectedStrategyState(id)
    if (id) localStorage.setItem('aegis.strategy', id); else localStorage.removeItem('aegis.strategy')
  }, [])
  const notify = useCallback((message, kind = 'info') => {
    const id = Math.random().toString(36).slice(2)
    setToasts((t) => [...t, { id, message, kind }])
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 6000)
  }, [])
  const bump = useCallback(() => { setTick((x) => x + 1); refreshStatus() }, [refreshStatus])

  return (
    <AppContext.Provider value={{ status, statusError, refreshStatus, selectedIncident, setSelectedIncident,
      selectedStrategy, setSelectedStrategy, notify, toasts, tick, bump }}>
      {children}
    </AppContext.Provider>
  )
}

export const useApp = () => useContext(AppContext)
