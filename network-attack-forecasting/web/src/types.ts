export interface MetricSet {
  precision: number
  recall: number
  f1: number
  false_positive_rate: number
  support: number
}

export interface Driver {
  feature: string
  label: string
  group: 'Flow' | 'Packet'
  attribution: number
  direction: string
  explanation: string
}

export interface ForecastStep {
  step: number
  timestamp: string
  infiltration_probability: number
  alert: boolean
  predicted_stage: string
  stage_probabilities: Record<string, number>
  drivers: Driver[]
}

export interface ObservedPoint {
  timestamp: string
  /** The model's one-step risk for this window, or null before it has enough context. */
  risk: number | null
  flow_count: number
  bytes_total: number
  packets_total: number
  unique_dst_ports: number
  scan_score: number
  syn_ratio: number
  retransmission_rate: number
  mean_payload_bytes: number
  actual_stage: string
}

export interface LatestFeature {
  feature: string
  label: string
  group: 'Flow' | 'Packet'
  value: number
  unit: string
  explanation: string
}

export interface FlaggedFlow {
  src_ip: string
  dst_ip: string
  src_port: number
  dst_port: number
  protocol: string
  first_seen: string
  last_seen: string
  packets: number
  bytes: number
  suspicion_score: number
  reasons: string[]
}

export interface MonitorEvent {
  timestamp: string
  level: 'info' | 'warn' | 'alert'
  code: string
  message: string
}

export interface LiveCursor {
  /** The scenario id or session token this timeline is served from. */
  source_id: string
  cursor: number
  start_cursor: number
  max_cursor: number
  at_end: boolean
}

export interface AnalysisPayload {
  schema_version: number
  generated_at: string
  /** Present only on live-monitor responses. */
  live?: LiveCursor
  /** What the model saw at this window, as log lines. */
  events: MonitorEvent[]
  delivery: {
    mode: 'local' | 'public-demo'
    uploads_enabled: boolean
  }
  source: {
    name: string
    kind: string
    input_format: string
    observed_windows: number
    latest_timestamp: string
    offline: boolean
    provenance: {
      scenario_id?: string
      scenario: string
      dataset: string
      evidence_tier: string
      claim: string
    }
  }
  headline: {
    severity: 'low' | 'guarded' | 'high' | 'critical'
    peak_probability: number
    peak_step: number
    peak_stage: string
    stage_confidence: number
    first_probability: number
    risk_delta: number
    first_alert_step: number | null
    time_to_alert_seconds: number | null
    alert_count: number
    summary: string
    recommended_action: string
  }
  forecast: ForecastStep[]
  observed: ObservedPoint[]
  latest_features: LatestFeature[]
  flagged_flows: FlaggedFlow[]
  feature_coverage: {
    total: number
    flow: number
    packet: number
    protocol_traceback: boolean
    formats: string[]
  }
  model: {
    name: string
    artifact: string
    status: string
    context_steps: number
    horizon_steps: number
    hidden_size: number
    risk_threshold: number
    risk_temperature: number
    interval_seconds: number
    weights_sha256: string
    honesty_boundary: string
  }
  benchmark: {
    status: string
    scope: string
    evaluated_samples: number
    primary: MetricSet
    baseline: MetricSet
    f1_delta: number
    recall_delta: number
    stage_accuracy: number
    normalized_state_mae: number
    horizons: Array<{
      horizon: number
      primary: MetricSet
      baseline: MetricSet
      stage_accuracy: number
    }>
    explanation: string
    honesty_boundary: string
  }
}

export interface Scenario {
  id: string
  label: string
  short_label: string
}

/**
 * What the monitor is playing: a bundled replay scenario, or a capture the
 * operator uploaded and the server parsed into a replayable session.
 */
export interface SessionSource {
  kind: 'session'
  token: string
  name: string
}

export type MonitorSource = { kind: 'scenario'; id: string } | SessionSource

export function sourceKey(source: MonitorSource): string {
  return source.kind === 'scenario' ? `scenario:${source.id}` : `session:${source.token}`
}
