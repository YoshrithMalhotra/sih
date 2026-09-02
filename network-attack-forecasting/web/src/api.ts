import type { AnalysisPayload, Scenario } from './types'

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

export function getScenarios(): Promise<Scenario[]> {
  return request<{ scenarios: Scenario[] }>('/api/scenarios').then((data) => data.scenarios)
}

export function analyseTraffic(form: FormData): Promise<AnalysisPayload> {
  return request('/api/analyse', { method: 'POST', body: form })
}
