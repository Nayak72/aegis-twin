import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { api } from '../api/client'
import { useApi } from '../hooks/usePolling'

const AppContext = createContext(null)

// Legacy keys from the incident-centric UI; removed on load so a stale incident/strategy can never be restored.
export const LEGACY_KEYS = ['aegis.incident', 'aegis.strategy']
export const SCENARIO_KEY = 'aegis.scenario'
const STRATEGY_KEY = 'aegis.strategySelection'

export function strategyScope(scenarioId, runId, simulationId) {
  return scenarioId && runId && simulationId ? `${scenarioId}|${runId}|${simulationId}` : null
}

function readStrategies() {
  try { return JSON.parse(sessionStorage.getItem(STRATEGY_KEY) || '{}') } catch { return {} }
}

// Shared scenario workspace state: registry (4 scenarios), the selected (viewed) scenario, the active run,
// the selected scenario's workspace, strategy selection scoped to (scenario, run, simulation), and toasts.
export function AppProvider({ children }) {
  const [status, setStatus] = useState(null)
  const [statusError, setStatusError] = useState(null)
  const [toasts, setToasts] = useState([])
  const [tick, setTick] = useState(0)
  const [scenarioId, setScenarioIdState] = useState(() => {
    LEGACY_KEYS.forEach((k) => localStorage.removeItem(k))
    return localStorage.getItem(SCENARIO_KEY) || null
  })
  const [strategies, setStrategies] = useState(readStrategies)

  const refreshStatus = useCallback(async () => {
    try { setStatus(await api.status()); setStatusError(null) } catch (e) { setStatusError(e) }
  }, [])
  useEffect(() => {
    refreshStatus()
    const t = setInterval(refreshStatus, 5000)
    return () => clearInterval(t)
  }, [refreshStatus])

  const registry = useApi((s) => api.scenarios(s), ['registry'], 8000)
  const scenarios = registry.data || []
  const active = useApi((s) => api.activeScenario(s), ['active'], 5000)
  const activeRun = active.data?.active || null
  const env = useApi((s) => api.environment(s), ['environment'], 30000)

  // Default the viewed scenario: the active one, else the first canonical scenario.
  useEffect(() => {
    if (!scenarios.length) return
    if (!scenarioId || !scenarios.some((s) => s.id === scenarioId)) {
      const next = activeRun?.scenario_id || scenarios[0].id
      setScenarioIdState(next)
      localStorage.setItem(SCENARIO_KEY, next)
    }
  }, [scenarios, scenarioId, activeRun?.scenario_id])

  const selectScenario = useCallback((id) => { // read-only view switch; never runs anything
    setScenarioIdState(id)
    localStorage.setItem(SCENARIO_KEY, id)
  }, [])

  const ws = useApi((s) => (scenarioId ? api.workspace(scenarioId, s) : Promise.resolve(null)), ['workspace', scenarioId], 4000,
    { enabled: !!scenarioId })
  const workspace = ws.data && ws.data.scenario?.id === scenarioId ? ws.data : null
  const runId = workspace?.run?.run_id || null
  const simulationId = workspace?.simulation?.simulation_id || null
  const historical = !!workspace?.historical
  const mutationsAllowed = !!workspace?.execution_eligibility?.mutations_allowed
  const validity = workspace?.simulation?.validity || null
  // Identity of the workspace scope: async mutation results are applied only if it is unchanged when they resolve.
  const scopeRef = useRef(null)
  scopeRef.current = `${scenarioId}|${runId}|${simulationId}`
  const scope = strategyScope(scenarioId, runId, simulationId)
  const selectedStrategyId = scope ? strategies[scope] || null : null
  const setSelectedStrategyId = useCallback((id) => {
    if (!scope) return
    setStrategies((m) => {
      const next = { ...m, [scope]: id }
      sessionStorage.setItem(STRATEGY_KEY, JSON.stringify(next))
      return next
    })
  }, [scope])

  const toastId = useRef(0)
  const notify = useCallback((message, kind = 'info') => {
    const id = ++toastId.current
    setToasts((t) => [...t, { id, message, kind }])
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 6000)
  }, [])
  // Refresh after an action: silent reloads keep the current scope (no flash of empty state, no scope reset).
  const reloaders = useRef([])
  reloaders.current = [registry.reload, active.reload, ws.reload, env.reload]
  const bump = useCallback(() => {
    setTick((x) => x + 1)
    refreshStatus()
    reloaders.current.forEach((r) => r(true))
  }, [refreshStatus])

  const value = useMemo(() => ({
    status, statusError, refreshStatus, notify, toasts, tick, bump,
    scenarios, registryError: registry.error, activeRun, scenarioId, selectScenario, environment: env.data, environmentError: env.error,
    workspace, workspaceError: ws.error, workspaceLoading: ws.loading && !workspace, reloadWorkspace: ws.reload,
    runId, simulationId, selectedStrategyId, setSelectedStrategyId, historical, mutationsAllowed, validity, scopeRef,
    workspaceStale: ws.stale,
  }), [historical, mutationsAllowed, validity, ws.stale, status, statusError, refreshStatus, notify, toasts, tick, bump, scenarios, registry.error, activeRun, scenarioId, env.data, env.error,
    selectScenario, workspace, ws.error, ws.loading, ws.reload, runId, simulationId, selectedStrategyId, setSelectedStrategyId])
  return <AppContext.Provider value={value}>{children}</AppContext.Provider>
}

export const useApp = () => useContext(AppContext)
