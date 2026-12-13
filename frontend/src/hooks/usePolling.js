import { useCallback, useEffect, useRef, useState } from 'react'

// Load data for a scope, optionally re-polling every `interval` ms.
// `scope` identifies what is being shown (e.g. [scenarioId, runId, simulationId, stage, strategyId]). When it changes the
// previous data is cleared immediately and any in-flight request is aborted, so a response for an old scope can never be
// displayed under a new one. The loader receives an AbortSignal.
//
// Single-flight polling: an interval tick never aborts a request that is still in flight (slow responses are not
// cancelled forever); the tick is simply skipped. Requests are aborted only when the scope changes or on unmount.
// Polling pauses while the document is hidden and backs off exponentially (capped) after consecutive errors.
export function scopeKey(scope) {
  return JSON.stringify(Array.isArray(scope) ? scope.map((x) => (x === undefined ? null : x)) : [scope])
}

const MAX_BACKOFF_FACTOR = 8

export function useApi(fn, scope = [], interval = 0, { enabled = true, refreshKey } = {}) {
  const key = scopeKey(scope)
  const [state, setState] = useState({ key, data: null, error: null, loading: enabled })
  const fnRef = useRef(fn)
  const ctl = useRef(null)
  const inflight = useRef(false)
  const keyRef = useRef(key)
  const failures = useRef(0)
  fnRef.current = fn
  keyRef.current = key

  const load = useCallback(async (silent = false, { force = false } = {}) => {
    if (!enabled) return null
    if (inflight.current && !force) return null // single-flight: never abort/restart an in-flight request on a tick
    if (force) ctl.current?.abort()
    const controller = new AbortController()
    ctl.current = controller
    inflight.current = true
    const myKey = keyRef.current
    setState((s) => ({ ...s, key: myKey, loading: !silent || s.key !== myKey, refreshing: silent }))
    try {
      const d = await fnRef.current(controller.signal)
      if (!controller.signal.aborted && keyRef.current === myKey) {
        failures.current = 0
        setState({ key: myKey, data: d, error: null, loading: false, stale: false })
      }
      return d
    } catch (e) {
      if (e?.name === 'AbortError' || controller.signal.aborted) return null
      failures.current += 1
      // Background refresh failures keep the valid same-scope data and flag it stale; a first load failure has no data.
      if (keyRef.current === myKey) setState((st) => ({ key: myKey, data: st.key === myKey ? st.data : null, error: e, loading: false, stale: st.key === myKey && st.data != null }))
      return null
    } finally {
      if (ctl.current === controller) inflight.current = false
    }
  }, [enabled])

  useEffect(() => {
    setState({ key, data: null, error: null, loading: enabled }) // clear immediately on scope change
    failures.current = 0
    inflight.current = false
    load(false, { force: true })
    let timer = null
    let stopped = false
    const schedule = () => {
      if (!interval || !enabled || stopped) return
      const factor = Math.min(MAX_BACKOFF_FACTOR, 2 ** failures.current)
      timer = setTimeout(async () => {
        if (typeof document === 'undefined' || document.visibilityState !== 'hidden') await load(true)
        schedule()
      }, interval * factor)
    }
    schedule()
    const onVisible = () => { if (document.visibilityState === 'visible' && interval && enabled) load(true) }
    if (typeof document !== 'undefined') document.addEventListener('visibilitychange', onVisible)
    return () => {
      stopped = true
      if (timer) clearTimeout(timer)
      if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', onVisible)
      ctl.current?.abort()
      inflight.current = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, interval, enabled])

  // External refresh trigger (e.g. the lab context revision advanced): reload silently without clearing data.
  const firstRefresh = useRef(true)
  useEffect(() => {
    if (firstRefresh.current) { firstRefresh.current = false; return }
    if (refreshKey !== undefined) load(true)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshKey])

  const current = state.key === key
  return {
    data: current ? state.data : null, error: current ? state.error : null, loading: current ? state.loading : true,
    stale: current ? !!state.stale : false, refreshing: current ? !!state.refreshing && !state.loading : false,
    reload: (silent = false) => load(silent, { force: !silent }),
    setData: (d) => setState((s) => ({ ...s, key, data: typeof d === 'function' ? d(s.data) : d })),
  }
}
