import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import { ApiError, api, setCsrfToken } from '../api/client'
import { useApi } from '../hooks/usePolling'

const AppContext = createContext(null)

// Legacy keys from earlier UIs; removed on load so a stale incident/strategy/rehearsal view can never be restored.
const VALID_SCENARIO_IDS = new Set([
  'excessive_firestore_access',
  'risky_privileged_session',
  'unauthorized_document_invocation',
  'abnormal_data_collection',
])
export const LEGACY_KEYS = ['aegis.incident', 'aegis.strategy', 'aegis.workspaceView']
export const SCENARIO_KEY = 'aegis.scenario'
const STRATEGY_KEY = 'aegis.strategySelection'
const VIEW_KEY = 'aegis.view' // { mode: 'active' | 'historical', scenarioId, runId } (sessionStorage; no secrets)
const INTENT_KEY = 'aegis.pendingIntent' // idempotency key of an intentional start/reset that may need a retry
const CONTEXT_INTERVAL = 1500

export function strategyScope(scenarioId, runId, simulationId) {
  return scenarioId && runId && simulationId ? `${scenarioId}|${runId}|${simulationId}` : null
}

function readJson(storage, key, fallback) {
  try { return JSON.parse(storage.getItem(key) || 'null') ?? fallback } catch { return fallback }
}

// A retry of the SAME intentional operation reuses its idempotency key, so a network failure never starts a
// second workflow/reset; a new intent (different operation or scenario) gets a fresh key.
export function intentKey(op, target) {
  const pending = readJson(sessionStorage, INTENT_KEY, null)
  if (pending && pending.op === op && pending.target === target) return pending.key
  const key = `${op}-${crypto.randomUUID()}`
  sessionStorage.setItem(INTENT_KEY, JSON.stringify({ op, target, key }))
  return key
}
export function clearIntent() { sessionStorage.removeItem(INTENT_KEY) }

// Accept a lab context snapshot only if it is not older than the one shown (monotonic, persisted backend revision);
// a different environment (mode switch) always replaces it.
export function acceptContext(prev, next) {
  if (!next) return prev
  if (!prev) return next
  if (prev.environment_id !== next.environment_id) return next
  return (next.context_revision ?? 0) >= (prev.context_revision ?? 0) ? next : prev
}

export function AppProvider({ children }) {
  const [status, setStatus] = useState(null)
  const [statusError, setStatusError] = useState(null)
  const [toasts, setToasts] = useState([])
  const [tick, setTick] = useState(0)
  const [lab, setLab] = useState(null)
  const [scenarioId, setScenarioIdState] = useState(() => {
    LEGACY_KEYS.forEach((k) => { localStorage.removeItem(k); sessionStorage.removeItem(k) })
    const saved = localStorage.getItem(SCENARIO_KEY)
    if (saved && !VALID_SCENARIO_IDS.has(saved)) {
      localStorage.removeItem(SCENARIO_KEY)
      return null
    }
    return saved || null
  })
  const [view, setViewState] = useState(() => readJson(sessionStorage, VIEW_KEY, { mode: 'active', scenarioId: null, runId: null }))
  const [strategies, setStrategies] = useState(() => readJson(sessionStorage, STRATEGY_KEY, {}))
  const [busyAction, setBusyAction] = useState(null)
  const [runDialog, setRunDialog] = useState(null) // { scenarioId } for the global Live Firebase run dialog
  const [signInOpen, setSignInOpen] = useState(false)
  const actionLock = useRef(false)

  // ---------------------------------------------------------------- authoritative lab context (single poller)
  const ctxPoll = useApi((s) => api.labContext(s), ['lab-context'], CONTEXT_INTERVAL)
  useEffect(() => {
    if (ctxPoll.data) setLab((prev) => acceptContext(prev, ctxPoll.data))
  }, [ctxPoll.data])
  const contextError = ctxPoll.error
  const contextRevision = lab?.context_revision ?? null
  useEffect(() => { setCsrfToken(lab?.operator_session?.csrf_token || null) }, [lab?.operator_session?.csrf_token])

  const refreshStatus = useCallback(async () => {
    try { setStatus(await api.status()); setStatusError(null) } catch (e) { setStatusError(e) }
  }, [])
  useEffect(() => {
    refreshStatus()
    const t = setInterval(() => { if (document.visibilityState !== 'hidden') refreshStatus() }, 8000)
    return () => clearInterval(t)
  }, [refreshStatus])

  const mode = lab?.mode || status?.mode || null
  const fixture = mode === 'fixture'
  const activeWorkflow = lab?.active_workflow || null
  const latestWorkflow = lab?.latest_workflow || null
  const workflow = activeWorkflow || latestWorkflow // what the global timeline shows
  const activeWorkflowId = lab?.active_workflow_id || null
  const activeRunId = lab?.active_run_id || null
  const activeScenarioId = lab?.active_scenario_id || null
  const operatorSession = lab?.operator_session || null
  const eligibility = lab?.mutation_eligibility || {}
  const labHealth = lab?.lab_health || null
  const recovery = lab?.recovery || null

  const registry = useApi((s) => api.scenarios(s), ['registry'], 20000, { refreshKey: contextRevision })
  const scenarios = registry.data || []
  const activeRun = lab?.active_run || null
  const env = useApi((s) => api.environment(s), ['environment'], 30000, { refreshKey: lab?.environment_revision })

  // ---------------------------------------------------------------- viewed scenario / run (active vs historical)
  const setView = useCallback((v) => { setViewState(v); sessionStorage.setItem(VIEW_KEY, JSON.stringify(v)) }, [])
  const selectScenarioRaw = useCallback((id) => { setScenarioIdState(id); localStorage.setItem(SCENARIO_KEY, id) }, [])
  const selectScenario = useCallback((id) => { // read-only view switch; never runs anything
    selectScenarioRaw(id)
    setView({ mode: 'active', scenarioId: null, runId: null })
  }, [selectScenarioRaw, setView])
  const openHistoricalRun = useCallback((sid, runId) => {
    selectScenarioRaw(sid)
    setView({ mode: 'historical', scenarioId: sid, runId })
  }, [selectScenarioRaw, setView])
  const returnToActiveRun = useCallback(() => {
    if (activeScenarioId) selectScenarioRaw(activeScenarioId)
    setView({ mode: 'active', scenarioId: null, runId: null })
  }, [activeScenarioId, selectScenarioRaw, setView])

  // A newly started workflow (from any page or tab) becomes the viewed scenario once; afterwards the user may browse.
  const followed = useRef(null)
  useEffect(() => {
    if (!activeWorkflowId || followed.current === activeWorkflowId) return
    followed.current = activeWorkflowId
    if (activeWorkflow?.scenario_id) {
      selectScenarioRaw(activeWorkflow.scenario_id)
      setView({ mode: 'active', scenarioId: null, runId: null })
    }
  }, [activeWorkflowId, activeWorkflow?.scenario_id, selectScenarioRaw, setView])

  // Default the viewed scenario: the active one, else the first canonical scenario.
  useEffect(() => {
    if (!scenarios.length) return
    if (!scenarioId || !scenarios.some((s) => s.id === scenarioId)) selectScenarioRaw(activeScenarioId || scenarios[0].id)
  }, [scenarios, scenarioId, activeScenarioId, selectScenarioRaw])

  const historicalView = view.mode === 'historical' && view.scenarioId === scenarioId && !!view.runId
  const activeBindingRunId = !historicalView && activeScenarioId === scenarioId ? activeRunId : null
  const viewedRunId = historicalView ? view.runId : activeBindingRunId
  const scenarioValid = !!scenarioId && scenarios.some((s) => s.id === scenarioId)
  const ws = useApi((s) => (scenarioValid ? api.workspace(scenarioId, viewedRunId, s) : Promise.resolve(null)),
    ['workspace', scenarioId, viewedRunId], 8000, { enabled: scenarioValid, refreshKey: contextRevision })
  const workspace = ws.data && ws.data.scenario?.id === scenarioId ? ws.data : null
  const runId = workspace?.run?.run_id || null
  const simulationId = workspace?.simulation?.simulation_id || null
  const historical = !!workspace?.historical
  const mutationsAllowed = !!workspace?.execution_eligibility?.mutations_allowed
  const validity = workspace?.simulation?.validity || null
  // Bind strictly to the viewed run (historical view only binds when workflow.run_id === viewedRunId).
  const viewedWorkflow = historicalView
    ? (workflow && workflow.run_id === viewedRunId ? workflow : null)
    : (workflow && workflow.scenario_id === scenarioId && (!runId || !workflow.run_id || workflow.run_id === runId) ? workflow : null)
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

  // ---------------------------------------------------------------- notifications and refresh
  const toastId = useRef(0)
  const notify = useCallback((message, kind = 'info') => {
    const id = ++toastId.current
    setToasts((t) => [...t, { id, message, kind }])
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 6000)
  }, [])
  const reloaders = useRef([])
  reloaders.current = [ctxPoll.reload, registry.reload, ws.reload, env.reload]
  const refreshContext = useCallback(() => { reloaders.current[0](true) }, [])
  const bump = useCallback(() => {
    setTick((x) => x + 1)
    refreshStatus()
    reloaders.current.forEach((r) => r(true))
  }, [refreshStatus])

  // One mutating lab action at a time from this tab; the backend enforces ownership across tabs/processes.
  const runAction = useCallback(async (name, fn) => {
    if (actionLock.current) return null
    actionLock.current = true
    setBusyAction(name)
    try {
      return await fn()
    } catch (e) {
      if (e instanceof ApiError && (e.code === 'operator_session_required' || e.code === 'operator_session_invalid')) setSignInOpen(true)
      notify(e.message, 'error')
      return null
    } finally {
      actionLock.current = false
      setBusyAction(null)
      bump()
    }
  }, [notify, bump])

  // ---------------------------------------------------------------- shared lab actions
  const startScenario = useCallback(async (id, opts = {}) => {
    if (!fixture && !opts.preview) { setRunDialog({ scenarioId: id }); return null } // Live Firebase: preview + authorize first
    return runAction('start', async () => {
      const key = intentKey('start', id)
      const body = { idempotency_key: key }
      if (opts.preview) {
        Object.assign(body, {
          preview_id: opts.preview.preview_id, approved_by: opts.approvedBy, acknowledge: true,
          scope_mode: opts.scopeMode || 'activation_and_containment',
          max_disruption: opts.maxDisruption, allowed_targets: opts.preview.default_containment_envelope?.allowed_targets,
          allowed_operation_types: opts.preview.default_containment_envelope?.allowed_operation_types,
        })
      }
      try {
        const r = await api.workflowStart(id, body)
        clearIntent()
        selectScenarioRaw(id)
        setView({ mode: 'active', scenarioId: null, runId: null })
        notify(`Workflow started for ${id.replaceAll('_', ' ')}.`, 'info')
        return r
      } catch (e) {
        if (!(e instanceof ApiError) || e.status !== 0) clearIntent() // keep the key only for a network-level retry
        throw e
      }
    })
  }, [fixture, runAction, selectScenarioRaw, setView, notify])

  const authorizeWorkflow = useCallback((body) => runAction('authorize', async () => {
    if (!activeWorkflowId) throw new Error('No workflow is awaiting authorization.')
    const r = await api.authorizeWorkflow(activeWorkflowId, { acknowledge: true, ...body })
    notify('Authorization recorded; the workflow revalidates it before any change.', 'info')
    return r
  }), [runAction, activeWorkflowId, notify])

  const cancelWorkflow = useCallback((reason) => runAction('cancel', async () => {
    if (!activeWorkflowId) return null
    const r = await api.cancelWorkflow(activeWorkflowId, reason)
    notify('Cancellation requested; the run (if any) and its evidence are preserved.', 'info')
    return r
  }), [runAction, activeWorkflowId, notify])

  const resetLab = useCallback(({ approvedBy, operationToken, reenableServiceAccounts = true, coordinate } = {}) => runAction('reset', async () => {
    const key = intentKey('reset', 'lab')
    try {
      const r = await api.reset({
        idempotency_key: key, approved_by: approvedBy || (fixture ? 'fixture-operator' : operatorSession?.operator_name),
        acknowledge: true, reenable_service_accounts: reenableServiceAccounts, operation_token: operationToken,
        // The reset preview (server state when the operator confirmed) is authoritative; the polled context is a fallback.
        coordinate_active_workflow: coordinate ?? !!eligibility.reset_requires_coordination,
      })
      clearIntent()
      setStrategies({})
      sessionStorage.removeItem(STRATEGY_KEY)
      setView({ mode: 'active', scenarioId: null, runId: null })
      return r
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 0) clearIntent()
      throw e
    }
  }), [runAction, fixture, operatorSession?.operator_name, eligibility.reset_requires_coordination, setView])

  const reverifyBaseline = useCallback(() => runAction('reverify', async () => {
    const r = await api.baselineReverify('operator_requested')
    notify(r.verified ? 'Baseline reverified: recovery cleared.' : 'Baseline could not be verified; recovery is still required.', r.verified ? 'success' : 'warn')
    return r
  }), [runAction, notify])

  const rollback = useCallback(({ scenarioId: sid, runId: rid, operationToken, approvedBy }) => runAction('rollback',
    () => api.rollback(sid, { run_id: rid, operation_token: operationToken, approved_by: approvedBy, acknowledge: true })), [runAction])

  const loginOperator = useCallback(async (name, secret) => {
    const r = await api.login(name, secret)
    setCsrfToken(r.csrf_token)
    setSignInOpen(false)
    notify(`Signed in as ${r.operator_name || name}.`, 'success')
    bump()
    return r
  }, [notify, bump])
  const logoutOperator = useCallback(async () => {
    try { await api.logout() } finally { setCsrfToken(null); bump() }
  }, [bump])

  const value = useMemo(() => ({
    status, statusError, refreshStatus, notify, toasts, tick, bump, refreshContext,
    lab, contextError, contextRevision, mode, fixture, labHealth, recovery, eligibility, operatorSession,
    activeWorkflow, latestWorkflow, workflow, activeWorkflowId, activeRunId, activeScenarioId,
    scenarios, registryError: registry.error, activeRun, scenarioId, selectScenario, environment: env.data, environmentError: env.error,
    viewMode: historicalView ? 'historical' : 'active', viewedRunId, openHistoricalRun, returnToActiveRun,
    workspace, workspaceError: ws.error, workspaceLoading: ws.loading && !workspace, reloadWorkspace: ws.reload,
    runId, simulationId, selectedStrategyId, setSelectedStrategyId, historical, mutationsAllowed, validity, scopeRef,
    workspaceStale: ws.stale, viewedWorkflow,
    busyAction, startScenario, authorizeWorkflow, cancelWorkflow, resetLab, reverifyBaseline, rollback,
    loginOperator, logoutOperator, runDialog, setRunDialog, signInOpen, setSignInOpen,
  }), [status, statusError, refreshStatus, notify, toasts, tick, bump, refreshContext, lab, contextError, contextRevision, mode, fixture,
    labHealth, recovery, eligibility, operatorSession, activeWorkflow, latestWorkflow, workflow, activeWorkflowId, activeRunId, activeScenarioId,
    scenarios, registry.error, activeRun, scenarioId, selectScenario, env.data, env.error, historicalView, viewedRunId, openHistoricalRun,
    returnToActiveRun, workspace, ws.error, ws.loading, ws.reload, ws.stale, runId, simulationId, selectedStrategyId, setSelectedStrategyId,
    historical, mutationsAllowed, validity, viewedWorkflow, busyAction, startScenario, authorizeWorkflow, cancelWorkflow, resetLab,
    reverifyBaseline, rollback, loginOperator, logoutOperator, runDialog, signInOpen])
  return <AppContext.Provider value={value}>{children}</AppContext.Provider>
}

export const useApp = () => useContext(AppContext)
