import { useCallback, useEffect, useRef, useState } from 'react'

// Load data for a scope, optionally re-polling every `interval` ms.
// `scope` identifies what is being shown (e.g. [scenarioId, runId, simulationId, stage, strategyId]). When it changes the
// previous data is cleared immediately and any in-flight request is aborted, so a response for an old scope can never be
// displayed under a new one. The loader receives an AbortSignal.
export function scopeKey(scope) {
  return JSON.stringify(Array.isArray(scope) ? scope.map((x) => (x === undefined ? null : x)) : [scope])
}

export function useApi(fn, scope = [], interval = 0, { enabled = true } = {}) {
  const key = scopeKey(scope)
  const [state, setState] = useState({ key, data: null, error: null, loading: enabled })
  const fnRef = useRef(fn)
  const ctl = useRef(null)
  const keyRef = useRef(key)
  fnRef.current = fn
  keyRef.current = key

  const load = useCallback(async (silent = false) => {
    if (!enabled) return null
    ctl.current?.abort()
    const controller = new AbortController()
    ctl.current = controller
    const myKey = keyRef.current
    if (!silent) setState((s) => ({ ...s, key: myKey, loading: true }))
    try {
      const d = await fnRef.current(controller.signal)
      if (!controller.signal.aborted && keyRef.current === myKey) setState({ key: myKey, data: d, error: null, loading: false })
      return d
    } catch (e) {
      if (e?.name === 'AbortError' || controller.signal.aborted) return null
      if (keyRef.current === myKey) setState({ key: myKey, data: null, error: e, loading: false })
      return null
    }
  }, [enabled])

  useEffect(() => {
    setState({ key, data: null, error: null, loading: enabled }) // clear immediately on scope change
    load()
    const t = interval && enabled ? setInterval(() => load(true), interval) : null
    return () => { if (t) clearInterval(t); ctl.current?.abort() }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, interval, enabled])

  const current = state.key === key
  return {
    data: current ? state.data : null, error: current ? state.error : null, loading: current ? state.loading : true,
    reload: load, setData: (d) => setState((s) => ({ ...s, key, data: typeof d === 'function' ? d(s.data) : d })),
  }
}
