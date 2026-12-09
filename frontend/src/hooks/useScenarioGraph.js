import { api } from '../api/client'
import { useApi } from './usePolling'

// Graph snapshot for one (scenario, run, simulation, stage, strategy) scope. Stale scopes are cleared and aborted.
export function useScenarioGraph(scenarioId, runId, stage, { simulationId, strategyId, interval = 0, enabled = true } = {}) {
  return useApi((signal) => api.graph(scenarioId, { stage, simulationId, strategyId, runId }, signal),
    [scenarioId, runId, simulationId, stage, strategyId], interval, { enabled: enabled && !!scenarioId })
}
