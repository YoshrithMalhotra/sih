import { Activity, Database, Network, PackageSearch } from 'lucide-react'
import { useState } from 'react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ReferenceDot,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { AnalysisPayload, ObservedPoint } from '../types'

const compact = new Intl.NumberFormat('en-IN', { notation: 'compact', maximumFractionDigits: 1 })

export function ForecastChart({ data }: { data: AnalysisPayload }) {
  const chartData = data.forecast.map((step) => ({
    ...step,
    minute: `+${Math.round((step.step * data.model.interval_seconds) / 60)}m`,
    risk: Math.round(step.infiltration_probability * 1000) / 10,
  }))
  if (chartData.length === 0) return <div className="chart-empty"><Activity size={18} /> No forecast steps in this result.</div>
  const threshold = Math.round(data.model.risk_threshold * 1000) / 10
  const { domain, ticks } = riskScale(chartData.map((point) => point.risk), threshold)
  const crossing = chartData.find((point) => point.alert)
  const peak = chartData.reduce((best, point) => (point.risk > best.risk ? point : best), chartData[0]!)
  const caption = crossing
    ? `Infiltration probability across ${chartData.length} forecast windows, crossing the ${threshold}% alert line at ${crossing.minute} and peaking at ${peak.risk}%.`
    : `Infiltration probability across ${chartData.length} forecast windows, peaking at ${peak.risk}% without reaching the ${threshold}% alert line.`
  return (
    <>
      <div className="chart-wrap" role="img" aria-label={caption}>
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={chartData} margin={{ top: 18, right: 18, left: -18, bottom: 0 }}>
            <defs>
              <linearGradient id="riskFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#58a6ff" stopOpacity={0.26} />
                <stop offset="100%" stopColor="#58a6ff" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid vertical={false} stroke="#ffffff0b" />
            <XAxis dataKey="minute" axisLine={false} tickLine={false} tick={monoTick} />
            <YAxis domain={domain} ticks={ticks} allowDecimals={false} axisLine={false} tickLine={false} tick={monoTickSmall} tickFormatter={(value: number) => `${value}%`} />
            <ReferenceLine
              y={threshold}
              stroke="#f0b64f"
              strokeDasharray="4 5"
              label={{ value: `ALERT ${threshold}%`, position: 'insideBottomRight', fill: '#f0b64f', fontSize: 9, fontFamily: 'JetBrains Mono', offset: 6 }}
            />
            <Tooltip content={<ForecastTooltip />} />
            <Area type="monotone" dataKey="risk" stroke="#58a6ff" fill="url(#riskFill)" strokeWidth={2.25} dot={{ r: 2.5, fill: '#06080d', stroke: '#58a6ff', strokeWidth: 1.6 }} activeDot={{ r: 4, fill: '#06080d', stroke: '#58a6ff', strokeWidth: 2 }} />
            {crossing && (
              <ReferenceDot
                x={crossing.minute}
                y={crossing.risk}
                r={5}
                fill="#06080d"
                stroke="#f0b64f"
                strokeWidth={2}
                label={{ value: `CROSSES ${crossing.minute}`, position: 'top', fill: '#f0b64f', fontSize: 9, fontFamily: 'JetBrains Mono', offset: 9 }}
              />
            )}
          </AreaChart>
        </ResponsiveContainer>
      </div>
      <div className="forecast-foot">
        <span><i className="legend-line risk" /> Forecast risk</span>
        <span><i className="legend-line threshold" /> Calibrated alert line</span>
        <b>{data.forecast.length} × {data.model.interval_seconds / 60} min windows</b>
      </div>
    </>
  )
}

// A fixed 0-100 axis flattens every forecast into the same straight line, because the
// probabilities only ever move inside a narrow band. Frame that band instead - but never
// tighter than MIN_SPAN points, or a one-point wobble fills the panel and reads as a
// dramatic climb. The alert line stays in view either way, so a quiet forecast still
// shows how much headroom is left before it would fire.
const MIN_SPAN = 12

function riskScale(values: number[], threshold: number): { domain: [number, number]; ticks: number[] } {
  const points = [...values, threshold]
  const low = Math.min(...points)
  const high = Math.max(...points)
  const pad = Math.max(high - low, MIN_SPAN) * 0.35
  let min = Math.max(0, Math.floor((low - pad) / 5) * 5)
  let max = Math.min(100, Math.ceil((high + pad) / 5) * 5)
  if (max - min < MIN_SPAN) {
    min = Math.max(0, Math.min(min, max - MIN_SPAN))
    max = Math.min(100, Math.max(max, min + MIN_SPAN))
  }
  const ticks = [...new Set(Array.from({ length: 5 }, (_, index) => Math.round(min + ((max - min) * index) / 4)))]
  return { domain: [min, max], ticks }
}

const trafficMetrics = {
  flow_count: { label: 'Flows', color: '#45d8e8', icon: Network },
  packets_total: { label: 'Packets', color: '#58a6ff', icon: PackageSearch },
  bytes_total: { label: 'Bytes', color: '#a78bfa', icon: Database },
} as const

type TrafficMetric = keyof typeof trafficMetrics

export function TrafficChart({ observed }: { observed: ObservedPoint[] }) {
  const [metric, setMetric] = useState<TrafficMetric>('flow_count')
  const configuration = trafficMetrics[metric]
  const chartData = observed.map((point) => ({
    ...point,
    time: new Date(point.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
  }))
  return (
    <div className="telemetry-chart">
      <div className="metric-switcher" aria-label="Telemetry measure">
        {(Object.keys(trafficMetrics) as TrafficMetric[]).map((key) => {
          const item = trafficMetrics[key]
          const Icon = item.icon
          return <button key={key} className={metric === key ? 'active' : ''} onClick={() => setMetric(key)}><Icon size={13} />{item.label}</button>
        })}
      </div>
      <div className="telemetry-chart-body" role="img" aria-label={`${configuration.label} across the observed traffic windows`}>
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={chartData} margin={{ top: 15, right: 8, left: -18, bottom: 0 }}>
            <defs>
              <linearGradient id="telemetryFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={configuration.color} stopOpacity={0.22} />
                <stop offset="100%" stopColor={configuration.color} stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid vertical={false} stroke="#ffffff0a" />
            <XAxis dataKey="time" axisLine={false} tickLine={false} tick={monoTickSmall} interval="preserveStartEnd" />
            <YAxis axisLine={false} tickLine={false} tick={monoTickSmall} tickFormatter={(value: number) => compact.format(value)} />
            <Tooltip content={<TrafficTooltip metric={metric} label={configuration.label} />} />
            <Area type="monotone" dataKey={metric} stroke={configuration.color} strokeWidth={2} fill="url(#telemetryFill)" />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  )
}

export function BenchmarkChart({ data }: { data: AnalysisPayload }) {
  const chartData = [
    { metric: 'Precision', AEGIS: data.benchmark.primary.precision * 100, Baseline: data.benchmark.baseline.precision * 100 },
    { metric: 'Recall', AEGIS: data.benchmark.primary.recall * 100, Baseline: data.benchmark.baseline.recall * 100 },
    { metric: 'F1', AEGIS: data.benchmark.primary.f1 * 100, Baseline: data.benchmark.baseline.f1 * 100 },
  ]
  return (
    <div className="benchmark-chart" role="img" aria-label="Precision, recall, and F1 comparison between AEGIS and logistic regression">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={chartData} margin={{ top: 12, right: 8, left: -15, bottom: 0 }} barGap={5}>
          <CartesianGrid vertical={false} stroke="#ffffff0a" />
          <XAxis dataKey="metric" axisLine={false} tickLine={false} tick={monoTick} />
          <YAxis domain={[0, 100]} axisLine={false} tickLine={false} tick={monoTickSmall} tickFormatter={(value: number) => `${value}%`} />
          <Tooltip content={<BenchmarkTooltip />} />
          <Legend iconType="rect" iconSize={8} wrapperStyle={{ fontFamily: 'JetBrains Mono', fontSize: 9, color: '#5a74a0' }} />
          <Bar dataKey="AEGIS" fill="#58a6ff" radius={[1, 1, 0, 0]} maxBarSize={28} />
          <Bar dataKey="Baseline" fill="#2e3c53" radius={[1, 1, 0, 0]} maxBarSize={28} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}

export function HorizonChart({ data }: { data: AnalysisPayload }) {
  const horizon = data.benchmark.horizons.map((item) => ({
    step: `K${item.horizon}`,
    AEGIS: item.primary.f1 * 100,
    Baseline: item.baseline.f1 * 100,
    Stage: item.stage_accuracy * 100,
  }))
  if (horizon.length === 0) return <div className="chart-empty"><Activity size={18} /> No horizon breakdown in this artifact.</div>
  return (
    <>
      <div className="horizon-chart" role="img" aria-label="AEGIS and baseline F1 plus stage accuracy by forecast horizon">
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={horizon} margin={{ top: 12, right: 12, left: -16, bottom: 0 }}>
            <CartesianGrid vertical={false} stroke="#ffffff0a" />
            <XAxis dataKey="step" axisLine={false} tickLine={false} tick={monoTick} />
            <YAxis domain={[0, 100]} axisLine={false} tickLine={false} tick={monoTickSmall} tickFormatter={(value: number) => `${value}%`} />
            <Tooltip content={<BenchmarkTooltip />} />
            <Line type="monotone" dataKey="AEGIS" stroke="#58a6ff" strokeWidth={2.2} dot={{ r: 3, fill: '#0a0d13', strokeWidth: 2 }} />
            <Line type="monotone" dataKey="Baseline" stroke="#51688f" strokeWidth={1.5} strokeDasharray="4 4" dot={false} />
            <Line type="monotone" dataKey="Stage" stroke="#a78bfa" strokeWidth={1.5} dot={false} />
          </LineChart>
        </ResponsiveContainer>
      </div>
      <div className="forecast-foot">
        <span><i className="legend-line" /> AEGIS F1</span>
        <span><i className="legend-line baseline" /> Baseline F1</span>
        <span><i className="legend-line stage" /> Stage accuracy</span>
      </div>
    </>
  )
}

const monoTick = { fill: '#526992', fontSize: 11, fontFamily: 'JetBrains Mono' }
const monoTickSmall = { fill: '#526992', fontSize: 9, fontFamily: 'JetBrains Mono' }

function ForecastTooltip({ active, payload }: { active?: boolean; payload?: Array<{ payload: { risk: number; predicted_stage: string; minute: string } }> }) {
  if (!active || !payload?.[0]) return null
  const item = payload[0].payload
  return <div className="chart-tooltip"><span>{item.minute}</span><strong>{item.risk}% risk</strong><small>{item.predicted_stage}</small></div>
}

function TrafficTooltip({ active, payload, metric, label }: { active?: boolean; payload?: Array<{ payload: ObservedPoint & { time: string } }>; metric: TrafficMetric; label: string }) {
  if (!active || !payload?.[0]) return null
  const item = payload[0].payload
  return <div className="chart-tooltip"><span>{item.time}</span><strong>{compact.format(item[metric])} {label.toLowerCase()}</strong><small>{item.actual_stage}</small></div>
}

function BenchmarkTooltip({ active, payload, label }: { active?: boolean; payload?: Array<{ name: string; value: number; color: string }>; label?: string }) {
  if (!active || !payload?.length) return null
  return <div className="chart-tooltip"><span>{label}</span>{payload.map((item) => <strong key={item.name} style={{ color: item.color }}>{item.name}: {item.value.toFixed(1)}%</strong>)}</div>
}
