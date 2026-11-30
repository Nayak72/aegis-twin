import { useCallback, useEffect, useRef, useState } from 'react'

// Load data from an async function, optionally re-polling every `interval` ms.
export function useApi(fn, deps = [], interval = 0) {
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(true)
  const fnRef = useRef(fn)
  const seq = useRef(0)
  fnRef.current = fn

  const load = useCallback(async (silent = false) => {
    const id = ++seq.current // ignore responses that arrive after a newer request (e.g. incident switched)
    if (!silent) setLoading(true)
    try {
      const d = await fnRef.current()
      if (id === seq.current) { setData(d); setError(null) }
      return d
    } catch (e) {
      if (id === seq.current) setError(e)
      return null
    } finally {
      if (!silent && id === seq.current) setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
    if (!interval) return undefined
    const t = setInterval(() => load(true), interval)
    return () => clearInterval(t)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, interval])

  return { data, error, loading, reload: load, setData }
}
