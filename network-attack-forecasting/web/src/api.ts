import type { AnalysisPayload, MonitorSource, Scenario } from './types'

async function request<T>(input: RequestInfo | URL, init?: RequestInit): Promise<T> {
  const response = await fetch(input, init)
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as { detail?: string } | null
    throw new Error(body?.detail ?? `Request failed with status ${response.status}`)
  }
  return (await response.json()) as T
}

export function getDemo(scenario: string, steps = 5): Promise<AnalysisPayload> {
  return request(`/api/demo/${encodeURIComponent(scenario)}?steps=${steps}`)
}

/**
 * One monitoring tick, from whichever timeline is loaded.
 *
 * A bundled scenario and an uploaded capture answer the same contract, so the
 * monitor does not care which one it is playing.
 */
export function getLive(source: MonitorSource, steps: number, cursor: number | null): Promise<AnalysisPayload> {
  const query = new URLSearchParams({ steps: String(steps) })
  if (cursor !== null) query.set('cursor', String(cursor))
  const path =
    source.kind === 'scenario'
      ? `/api/live/${encodeURIComponent(source.id)}`
      : `/api/session/${encodeURIComponent(source.token)}/live`
  return request(`${path}?${query}`)
}

export function getScenarios(): Promise<Scenario[]> {
  return request<{ scenarios: Scenario[] }>('/api/scenarios').then((data) => data.scenarios)
}

export function analyseTraffic(form: FormData): Promise<AnalysisPayload> {
  return request('/api/analyse', { method: 'POST', body: form })
}
