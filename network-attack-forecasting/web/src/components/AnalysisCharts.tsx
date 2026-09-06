import { Activity, Database, Network, PackageSearch } from 'lucide-react'
import { useState } from 'react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ComposedChart,
  Legend,
  Line,
  LineChart,
  ReferenceArea,
  ReferenceDot,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { formatBytes, formatCount } from '../format'
import { useChartTokens } from '../theme'
import type { ChartTheme } from '../theme'
import type { AnalysisPayload, ObservedPoint } from '../types'

// Recharts animates every series in from a zero-width clip on mount. The
// sections already fade in through motion, and this dashboard is remounted on
// every scenario switch and horizon change, so the extra sweep only re-hid
// data the operator had just asked for. It also left the charts completely
// blank wherever requestAnimationFrame does not tick - print, background
// tabs, screen capture - so the series are drawn immediately instead.
const noAnimation = { isAnimationActive: false } as const

const monoTick = (theme: ChartTheme) => ({ fill: theme.t6, fontSize: 11, fontFamily: 'JetBrains Mono' })
const monoTickSmall = (theme: ChartTheme) => ({ fill: theme.t6, fontSize: 9, fontFamily: 'JetBrains Mono' })

function isBenign(stage: string): boolean {
  return stage === '' || stage.startsWith('Benign')
}

interface MonitorRow {
  key: string
  label: string
  timestamp: string
  /** Risk the model assigned to a window that has already happened. */
  observed: number | null
  /** Risk it projects for a window that has not. */
  forecast: number | null
  stage: string
  future: boolean
  alert: boolean
}

/**
 * Observed history and the forecast on one probability axis.
 *
 * Both halves are the same measure: the world model's calibrated infiltration
 * probability. History is scored one window at a time from the context ending
 * just before it, and the forecast rolls the same model forward from now, so
 * the line can legitimately continue across the divider rather than splicing
 * two different quantities together. Windows that carry a reviewed attack label
 * are banded behind the line, which is what makes the past half evidence rather
 * than decoration.
 */
export function MonitorChart({ data }: { data: AnalysisPayload }) {
  const theme = useChartTokens()
  const interval = data.model.interval_seconds
  const rows: MonitorRow[] = []

  data.observed.forEach((point, index) => {
    rows.push({
      key: `o${index}`,
      label: new Date(point.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      timestamp: point.timestamp,
      observed: point.risk === null ? null : Math.round(point.risk * 1000) / 10,
      forecast: null,
      stage: point.actual_stage,
      future: false,
      alert: false,
    })
  })

  // The join row carries both series at the same value so the forecast leaves
  // the observed line exactly where monitoring stops, instead of starting one
  // window later in mid-air.
  const join = rows.at(-1)
  if (join) join.forecast = join.observed

  data.forecast.forEach((step, index) => {
    rows.push({
      key: `f${index}`,
      label: `+${Math.round((step.step * interval) / 60)}m`,
      timestamp: step.timestamp,
      observed: null,
      forecast: Math.round(step.infiltration_probability * 1000) / 10,
      stage: step.predicted_stage,
      future: true,
      alert: step.alert,
    })
  })

  if (rows.length === 0) {
    return <div className="chart-empty"><Activity size={18} /> No traffic windows in this result.</div>
  }

  const threshold = Math.round(data.model.risk_threshold * 1000) / 10
  const values = rows.flatMap((row) => [row.observed, row.forecast]).filter((value): value is number => value !== null)
  const { domain, ticks } = riskScale(values, threshold)
  const crossing = rows.find((row) => row.future && row.alert)
  const attackBands = labelledAttackBands(rows)
  const firstFuture = rows.find((row) => row.future)
  const observedCount = rows.filter((row) => !row.future).length
  const caption = crossing
    ? `Monitored infiltration probability across ${observedCount} observed windows, continuing into a ${data.forecast.length}-window forecast that crosses the ${threshold}% alert line at ${crossing.label}.`
    : `Monitored infiltration probability across ${observedCount} observed windows, continuing into a ${data.forecast.length}-window forecast that stays below the ${threshold}% alert line.`

  return (
    <>
      <div className="monitor-chart" role="img" aria-label={caption}>
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart data={rows} margin={{ top: 20, right: 30, left: -18, bottom: 0 }}>
            <defs>
              <linearGradient id="monitorFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={theme.cyan} stopOpacity={0.24} />
                <stop offset="100%" stopColor={theme.cyan} stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid vertical={false} stroke={theme.line} />
            {attackBands.map((band) => (
              <ReferenceArea
                key={band.from}
                x1={band.from}
                x2={band.to}
                fill={theme.danger}
                fillOpacity={0.075}
                stroke="none"
              />
            ))}
            {firstFuture && join && (
              <ReferenceArea
                x1={join.key}
                x2={rows[rows.length - 1]!.key}
                fill={theme.accent}
                fillOpacity={0.09}
                stroke="none"
              />
            )}
            <XAxis
              dataKey="key"
              axisLine={false}
              tickLine={false}
              tick={monoTickSmall(theme)}
              interval="preserveStartEnd"
              minTickGap={38}
              tickFormatter={(key: string) => rows.find((row) => row.key === key)?.label ?? ''}
            />
            <YAxis
              domain={domain}
              ticks={ticks}
              allowDecimals={false}
              axisLine={false}
              tickLine={false}
              tick={monoTickSmall(theme)}
              tickFormatter={(value: number) => `${value}%`}
            />
            <ReferenceLine
              y={threshold}
              stroke={theme.amber}
              strokeDasharray="4 5"
              label={{ value: `ALERT ${threshold}%`, position: 'insideBottomLeft', fill: theme.amber, fontSize: 9, fontFamily: 'JetBrains Mono', offset: 6 }}
            />
            {join && (
              <ReferenceLine
                x={join.key}
                stroke={theme.accent}
                strokeDasharray="3 4"
                label={{ value: 'NOW', position: 'top', fill: theme.accent, fontSize: 9, fontFamily: 'JetBrains Mono', offset: 8 }}
              />
            )}
            <Tooltip content={<MonitorTooltip />} />
            <Area
              {...noAnimation}
              type="monotone"
              dataKey="observed"
              name="Monitored"
              stroke={theme.cyan}
              strokeWidth={2}
              fill="url(#monitorFill)"
              connectNulls={false}
              dot={false}
              activeDot={{ r: 4, fill: theme.panel, stroke: theme.cyan, strokeWidth: 2 }}
            />
            <Line
              {...noAnimation}
              type="monotone"
              dataKey="forecast"
              name="Forecast"
              stroke={theme.accent}
              strokeWidth={2.25}
              strokeDasharray="5 4"
              connectNulls={false}
              dot={{ r: 2.5, fill: theme.panel, stroke: theme.accent, strokeWidth: 1.6 }}
              activeDot={{ r: 4, fill: theme.panel, stroke: theme.accent, strokeWidth: 2 }}
            />
            {crossing && (
              <ReferenceDot
                x={crossing.key}
                y={crossing.forecast ?? threshold}
                r={5}
                fill={theme.panel}
                stroke={theme.amber}
                strokeWidth={2}
                label={{ value: `CROSSES ${crossing.label}`, position: 'top', fill: theme.amber, fontSize: 9, fontFamily: 'JetBrains Mono', offset: 9 }}
              />
            )}
          </ComposedChart>
        </ResponsiveContainer>
      </div>
      <div className="forecast-foot">
        <span><i className="legend-line monitored" /> Monitored risk</span>
        <span><i className="legend-line forecast" /> Forecast risk</span>
        <span><i className="legend-line threshold" /> Alert line</span>
        {attackBands.length > 0 && <span><i className="legend-line labelled" /> Reviewed attack label</span>}
        <b>{observedCount} observed · {data.forecast.length} × {interval / 60} min ahead</b>
      </div>
    </>
  )
}

/** Contiguous runs of observed windows carrying a reviewed attack label. */
function labelledAttackBands(rows: MonitorRow[]): Array<{ from: string; to: string }> {
  const bands: Array<{ from: string; to: string }> = []
  let open: { from: string; to: string } | null = null
  for (const row of rows) {
    if (!row.future && !isBenign(row.stage)) {
      if (open) open.to = row.key
      else open = { from: row.key, to: row.key }
    } else if (open) {
      bands.push(open)
      open = null
    }
  }
  if (open) bands.push(open)
  return bands
}

function MonitorTooltip({ active, payload }: { active?: boolean; payload?: Array<{ payload: MonitorRow }> }) {
  if (!active || !payload?.[0]) return null
  const row = payload[0].payload
  const value = row.future ? row.forecast : row.observed
  if (value === null) return null
  const clock = new Date(row.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  return (
    <div className="chart-tooltip">
      <span>{row.future ? `${row.label} ahead · ${clock}` : clock}</span>
      <strong>{value}% risk</strong>
      <small>{row.future ? `Predicted ${row.stage}` : isBenign(row.stage) ? 'Monitored · no attack label' : `Labelled ${row.stage}`}</small>
    </div>
  )
}

// A fixed 0-100 axis flattens every forecast into the same straight line, because the
// probabilities only ever move inside a narrow band. Frame that band instead - but never
// tighter than MIN_SPAN points, or a one-point wobble fills the panel and reads as a
// dramatic climb. The alert line stays in view either way, so a quiet forecast still
// shows how much headroom is left before it would fire.
const MIN_SPAN = 12

// Slicing the framed band into four equal parts produced axis labels like
// 50/56/63/69/75, which nobody can read a value off. Snap the domain and the
// ticks to a round step instead. Every candidate divides 100, so clamping the
// domain at either end still lands on a labelled tick.
const NICE_STEPS = [2, 5, 10, 20, 25, 50]

function riskScale(values: number[], threshold: number): { domain: [number, number]; ticks: number[] } {
  const points = [...values, threshold]
  const low = Math.min(...points)
  const high = Math.max(...points)
  const pad = Math.max(high - low, MIN_SPAN) * 0.35
  const span = Math.min(100, high + pad) - Math.max(0, low - pad)
  const step = NICE_STEPS.find((candidate) => span / candidate <= 5) ?? 50
  const min = Math.max(0, Math.floor((low - pad) / step) * step)
  const max = Math.min(100, Math.ceil((high + pad) / step) * step)
  const ticks: number[] = []
  for (let tick = min; tick <= max + 1e-9; tick += step) ticks.push(Math.round(tick))
  return { domain: [min, max], ticks }
}

const trafficMetrics = {
  flow_count: { label: 'Flows', token: 'cyan', icon: Network },
  packets_total: { label: 'Packets', token: 'accent', icon: PackageSearch },
  bytes_total: { label: 'Bytes', token: 'violet', icon: Database },
} as const

type TrafficMetric = keyof typeof trafficMetrics

export function TrafficChart({ observed }: { observed: ObservedPoint[] }) {
  const theme = useChartTokens()
  const [metric, setMetric] = useState<TrafficMetric>('flow_count')
  const configuration = trafficMetrics[metric]
  const color = theme[configuration.token]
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
          {/* The right margin has to clear half of the final time label, which
              preserveStartEnd always draws. */}
          <AreaChart data={chartData} margin={{ top: 15, right: 22, left: -18, bottom: 0 }}>
            <defs>
              <linearGradient id="telemetryFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={color} stopOpacity={0.22} />
                <stop offset="100%" stopColor={color} stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid vertical={false} stroke={theme.line} />
            <XAxis dataKey="time" axisLine={false} tickLine={false} tick={monoTickSmall(theme)} interval="preserveStartEnd" minTickGap={44} />
            <YAxis axisLine={false} tickLine={false} tick={monoTickSmall(theme)} width={58} tickFormatter={formatMeasure(metric)} />
            <Tooltip content={<TrafficTooltip metric={metric} label={configuration.label} />} />
            <Area {...noAnimation} type="monotone" dataKey={metric} stroke={color} strokeWidth={2} fill="url(#telemetryFill)" />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  )
}

export function BenchmarkChart({ data }: { data: AnalysisPayload }) {
  const theme = useChartTokens()
  const chartData = [
    { metric: 'Precision', AEGIS: data.benchmark.primary.precision * 100, Baseline: data.benchmark.baseline.precision * 100 },
    { metric: 'Recall', AEGIS: data.benchmark.primary.recall * 100, Baseline: data.benchmark.baseline.recall * 100 },
    { metric: 'F1', AEGIS: data.benchmark.primary.f1 * 100, Baseline: data.benchmark.baseline.f1 * 100 },
  ]
  return (
    <div className="benchmark-chart" role="img" aria-label="Precision, recall, and F1 comparison between AEGIS and logistic regression">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={chartData} margin={{ top: 12, right: 8, left: -15, bottom: 0 }} barGap={5}>
          <CartesianGrid vertical={false} stroke={theme.line} />
          <XAxis dataKey="metric" axisLine={false} tickLine={false} tick={monoTick(theme)} />
          <YAxis domain={[0, 100]} axisLine={false} tickLine={false} tick={monoTickSmall(theme)} tickFormatter={(value: number) => `${value}%`} />
          <Tooltip content={<BenchmarkTooltip />} />
          <Legend iconType="rect" iconSize={8} wrapperStyle={{ fontFamily: 'JetBrains Mono', fontSize: 9, color: theme.t9 }} />
          <Bar {...noAnimation} dataKey="AEGIS" fill={theme.accent} radius={[1, 1, 0, 0]} maxBarSize={28} />
          <Bar {...noAnimation} dataKey="Baseline" fill={theme.t0} radius={[1, 1, 0, 0]} maxBarSize={28} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}

export function HorizonChart({ data }: { data: AnalysisPayload }) {
  const theme = useChartTokens()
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
            <CartesianGrid vertical={false} stroke={theme.line} />
            <XAxis dataKey="step" axisLine={false} tickLine={false} tick={monoTick(theme)} />
            <YAxis domain={[0, 100]} axisLine={false} tickLine={false} tick={monoTickSmall(theme)} tickFormatter={(value: number) => `${value}%`} />
            <Tooltip content={<BenchmarkTooltip />} />
            <Line {...noAnimation} type="monotone" dataKey="AEGIS" stroke={theme.accent} strokeWidth={2.2} dot={{ r: 3, fill: theme.panel, strokeWidth: 2 }} />
            <Line {...noAnimation} type="monotone" dataKey="Baseline" stroke={theme.t6} strokeWidth={1.5} strokeDasharray="4 4" dot={false} />
            <Line {...noAnimation} type="monotone" dataKey="Stage" stroke={theme.violet} strokeWidth={1.5} dot={false} />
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

function TrafficTooltip({ active, payload, metric, label }: { active?: boolean; payload?: Array<{ payload: ObservedPoint & { time: string } }>; metric: TrafficMetric; label: string }) {
  if (!active || !payload?.[0]) return null
  const item = payload[0].payload
  const measure = metric === 'bytes_total' ? formatBytes(item[metric]) : `${formatCount(item[metric])} ${label.toLowerCase()}`
  return <div className="chart-tooltip"><span>{item.time}</span><strong>{measure}</strong><small>{item.actual_stage}</small></div>
}

// Bytes climb far past the point where a plain compact suffix stays readable,
// so the byte series gets the 1024 ladder and the tallies keep K/M.
function formatMeasure(metric: TrafficMetric): (value: number) => string {
  return metric === 'bytes_total' ? formatBytes : formatCount
}

function BenchmarkTooltip({ active, payload, label }: { active?: boolean; payload?: Array<{ name: string; value: number; color: string }>; label?: string }) {
  if (!active || !payload?.length) return null
  return <div className="chart-tooltip"><span>{label}</span>{payload.map((item) => <strong key={item.name} style={{ color: item.color }}>{item.name}: {item.value.toFixed(1)}%</strong>)}</div>
}
