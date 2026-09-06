import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { AnimatePresence, motion } from 'motion/react'
import {
  Activity,
  ArrowUpRight,
  Binary,
  BrainCircuit,
  ChevronRight,
  CircleDot,
  Crosshair,
  DatabaseZap,
  FileUp,
  Gauge,
  LoaderCircle,
  LockKeyhole,
  Maximize2,
  MessageSquareText,
  Minimize2,
  Moon,
  Radar,
  RotateCw,
  ShieldCheck,
  Sun,
  TerminalSquare,
  X,
} from 'lucide-react'
import { lazy, Suspense, useEffect, useRef, useState } from 'react'
import { getDemo } from './api'
import { BriefingDialog, UploadDialog } from './components/Dialogs'
import { LiveMonitorPanel } from './components/LiveMonitor'
import { OperatorControls } from './components/OperatorControls'
import { useLiveFeed } from './live'
import type { LiveSpeed } from './live'
import { MonitorLog } from './components/MonitorLog'
import { ChartThemeContext, useChartTheme, useTheme } from './theme'
import type { ResolvedTheme } from './theme'
import { sourceKey } from './types'
import type { AnalysisPayload, MonitorSource, SessionSource } from './types'

/**
 * The timeline and position carried in the address bar.
 *
 * A monitored window is a thing you want to point someone at, so `?src=` and
 * `?at=` name one. Session tokens live in the server's memory, so a link to an
 * uploaded capture survives a page reload but not a restart - the monitor says
 * so rather than failing silently.
 */
function readLocation(): { src: string | null; at: number | null } {
  const query = new URLSearchParams(window.location.search)
  const at = Number(query.get('at'))
  return { src: query.get('src'), at: Number.isFinite(at) && query.get('at') !== null ? at : null }
}

function writeLocation(source: MonitorSource, cursor: number | null): void {
  const query = new URLSearchParams(window.location.search)
  query.set('src', sourceKey(source))
  if (cursor === null) query.delete('at')
  else query.set('at', String(cursor))
  // replaceState, not pushState: streaming would otherwise bury the operator's
  // real history under one entry per window.
  window.history.replaceState(null, '', `${window.location.pathname}?${query}`)
}

const AnalysisSections = lazy(() => import('./components/AnalysisSections').then((module) => ({ default: module.AnalysisSections })))

const scenarios = [
  { id: 'lead-in', label: 'Pre-attack lead-in' },
  { id: 'held-out-attack', label: 'Held-out attack' },
  { id: 'held-out-clear', label: 'Held-out clear' },
]

const percentage = new Intl.NumberFormat('en-IN', {
  style: 'percent',
  maximumFractionDigits: 0,
})

const navSections = [
  { id: 'mission', label: 'Mission control', icon: Gauge, index: '01' },
  { id: 'forecast', label: 'Forecast signal', icon: Activity, index: '02' },
  { id: 'attack-path', label: 'Attack path', icon: Radar, index: '03' },
  { id: 'explain', label: 'Explainability', icon: BrainCircuit, index: '04' },
  { id: 'evidence', label: 'Evidence lab', icon: DatabaseZap, index: '05' },
]

function App() {
  // Read once: later renders must not re-read an address bar this app rewrites.
  const [initial] = useState(readLocation)
  const [scenario, setScenario] = useState(() => {
    const named = initial.src?.startsWith('scenario:') ? initial.src.slice('scenario:'.length) : null
    return named && scenarios.some((item) => item.id === named) ? named : 'lead-in'
  })
  const [steps, setSteps] = useState(5)
  // A capture the server has parsed into a replayable timeline. Restored from
  // the address bar so a reload keeps playing the same upload.
  const [session, setSession] = useState<SessionSource | null>(() => {
    const token = initial.src?.startsWith('session:') ? initial.src.slice('session:'.length) : null
    return token ? { kind: 'session', token, name: 'Uploaded capture' } : null
  })
  const [uploaded, setUploaded] = useState<AnalysisPayload | null>(null)
  const [uploadOpen, setUploadOpen] = useState(false)
  const [briefingOpen, setBriefingOpen] = useState(false)
  const [presentationMode, setPresentationMode] = useState(Boolean(document.fullscreenElement))
  const [monitoring, setMonitoring] = useState(false)
  const [speed, setSpeed] = useState<LiveSpeed>('2x')
  const { resolved, toggle: toggleTheme } = useTheme()
  const chartTheme = useChartTheme(resolved)
  const analysis = useQuery({
    queryKey: ['demo', scenario, steps],
    queryFn: () => getDemo(scenario, steps),
    placeholderData: keepPreviousData,
  })
  // An uploaded capture and a bundled scenario are both just timelines the
  // monitor can play, so the only difference is which one is loaded.
  const source: MonitorSource = session ?? { kind: 'scenario', id: scenario }
  const feed = useLiveFeed(source, steps, monitoring, speed)
  // A tick wins once one has landed; before that the panel shows whatever the
  // timeline arrived with - the scenario query, or the upload's own result.
  // Pausing therefore holds the current window instead of snapping back.
  const data = feed.data ?? uploaded ?? analysis.data
  const publicDemo = data?.delivery.mode === 'public-demo'
  const uploadsEnabled = data?.delivery.uploads_enabled === true
  const refreshing = !session && !monitoring && analysis.isFetching && Boolean(analysis.data)
  // Every live tick is a new payload. Keying the body on its timestamp would
  // tear down and rebuild every section once a second, so the view identity is
  // the thing the operator actually switched: the timeline or the horizon.
  const viewKey = `${sourceKey(source)}-${steps}`
  const activeSection = useActiveSection(viewKey)
  // While the next scenario loads, react-query deliberately keeps the previous
  // one's payload on screen so the dashboard does not blank out. The chart can
  // show that (dimmed); the log must not record it, or a timeline would open
  // with another timeline's windows already in its history.
  const showing = data?.live?.source_id === (source.kind === 'session' ? source.token : source.id)

  // Keep the address bar on the window being shown.
  useEffect(() => {
    writeLocation(source, data?.live?.cursor ?? null)
    // `source` is rebuilt each render but identified by its key.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [viewKey, data?.live?.cursor])

  // Restoring a session from a link, or landing on one mid-timeline, needs the
  // feed to fetch that window rather than the timeline's default landing frame.
  const restored = useRef(false)
  useEffect(() => {
    if (restored.current || initial.at === null) return
    restored.current = true
    feed.seek(initial.at)
  }, [feed, initial.at])

  useEffect(() => {
    const shortcut = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target
      if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement || target instanceof HTMLSelectElement) return
      if (target instanceof HTMLElement && target.isContentEditable) return
      if (uploadOpen || briefingOpen) return
      const key = event.key.toLowerCase()
      if (key === 'u' && uploadsEnabled) {
        event.preventDefault()
        setUploadOpen(true)
      } else if (key === 'b') {
        event.preventDefault()
        setBriefingOpen(true)
      } else if (key === 'p') {
        event.preventDefault()
        if (document.fullscreenElement) void document.exitFullscreen()
        else void document.documentElement.requestFullscreen()
      } else if (key === 'l') {
        event.preventDefault()
        setMonitoring((current) => !current)
      } else if (key === 't') {
        event.preventDefault()
        toggleTheme()
      } else if (key >= '1' && key <= String(scenarios.length)) {
        event.preventDefault()
        setUploaded(null)
        setScenario(scenarios[Number(key) - 1]!.id)
      }
    }
    window.addEventListener('keydown', shortcut)
    return () => window.removeEventListener('keydown', shortcut)
  }, [uploadOpen, briefingOpen, uploadsEnabled, toggleTheme])

  useEffect(() => {
    document.title = data
      ? `AEGIS // ${Math.round(data.headline.peak_probability * 100)}% peak · ${data.headline.peak_stage}`
      : 'AEGIS // Forecast Command'
  }, [data])

  useEffect(() => {
    const update = () => setPresentationMode(Boolean(document.fullscreenElement))
    document.addEventListener('fullscreenchange', update)
    return () => document.removeEventListener('fullscreenchange', update)
  }, [])

  const togglePresentation = () => {
    if (document.fullscreenElement) void document.exitFullscreen()
    else void document.documentElement.requestFullscreen()
  }

  const selectScenario = (id: string) => {
    setUploaded(null)
    setSession(null)
    setScenario(id)
  }

  // The upload response is itself the first frame of a replayable session.
  const loadUpload = (payload: AnalysisPayload) => {
    const token = payload.live?.source_id
    setUploaded(payload)
    setSession(token ? { kind: 'session', token, name: payload.source.name } : null)
  }

  return (
    <ChartThemeContext value={chartTheme}>
    <div className={presentationMode ? 'app-shell presentation-mode' : 'app-shell'}>
      <a className="skip-link" href="#mission">Skip to dashboard content</a>
      <div className="ambient-grid" aria-hidden="true" />
      <main className="main-surface">
        <Topbar
          {...(uploadsEnabled ? { onUpload: () => setUploadOpen(true) } : {})}
          data={data}
          activeSection={activeSection}
          onBriefing={() => setBriefingOpen(true)}
          presentationMode={presentationMode}
          onPresentation={togglePresentation}
          publicDemo={publicDemo}
          theme={resolved}
          onTheme={toggleTheme}
        />
        <div className="scenario-strip" aria-label="Replay scenario">
          <span className="eyebrow">
            <CircleDot size={12} /> {session ? 'Uploaded capture · replayable' : publicDemo ? 'Public read-only replay' : 'Real-traffic replay'}
            {session && <button className="uploaded-clear" onClick={() => selectScenario(scenario)} title="Discard this uploaded capture and return to the replay scenarios"><X size={11} /> Back to replay</button>}
            {refreshing && <span className="sync-pill" role="status"><LoaderCircle className="spin" size={11} /> SYNCING</span>}
          </span>
          <div className="scenario-tabs">
            {scenarios.map((item, index) => (
              <button
                className={!session && scenario === item.id ? 'scenario-tab active' : 'scenario-tab'}
                key={item.id}
                aria-pressed={!session && scenario === item.id}
                title={`Switch scenario (${index + 1})`}
                onClick={() => selectScenario(item.id)}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>
        {data && <OperatorControls data={data} horizon={steps} replayMode onHorizonChange={setSteps} />}
        <AnimatePresence mode="wait">
          {!data && analysis.isPending ? (
            <LoadingState key="loading" />
          ) : !data && analysis.isError ? (
            <ErrorState key="error" message={analysis.error.message} onRetry={() => void analysis.refetch()} />
          ) : data ? (
            <div key={viewKey} className={refreshing ? 'analysis-body refreshing' : 'analysis-body'}>
              <MissionControl
                data={data}
                monitor={
                  <LiveMonitorPanel
                    data={data}
                    source={source}
                    active={monitoring}
                    streaming={feed.streaming && monitoring}
                    error={feed.error}
                    speed={speed}
                    publicDemo={publicDemo}
                    onToggle={() => setMonitoring((current) => !current)}
                    onSpeed={setSpeed}
                    onSeek={feed.seek}
                    onRetry={feed.resume}
                  />
                }
                log={<MonitorLog key={viewKey} events={showing ? data.events : []} streaming={feed.streaming && monitoring} />}
              />
              <SignalTape data={data} monitoring={monitoring} />
              <Suspense fallback={<div className="section-loader"><span /> Loading analytical layers…</div>}><AnalysisSections data={data} /></Suspense>
            </div>
          ) : null}
        </AnimatePresence>
      </main>
      {uploadsEnabled && <UploadDialog open={uploadOpen} onOpenChange={setUploadOpen} onComplete={loadUpload} />}
      <BriefingDialog data={data} open={briefingOpen} onOpenChange={setBriefingOpen} />
    </div>
    </ChartThemeContext>
  )
}

const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches

function useCountUp(target: number, duration = 900): number {
  const [value, setValue] = useState(() => (reducedMotion() ? target : 0))
  // Read, never rendered from: the animation needs its own starting point, and
  // depending on `value` would restart the climb on its own first frame.
  const from = useRef(value)
  useEffect(() => {
    // Zero span makes the first frame resolve straight to the target, so a
    // reduced-motion viewer never sees the climb.
    const span = reducedMotion() ? 0 : duration
    let frame = 0
    const start = performance.now()
    // Live monitoring re-renders the headline every window. Easing out of the
    // figure already on screen turns that into a nudge; easing out of zero
    // would flash the gauge back to empty on every tick.
    const origin = from.current
    const tick = (now: number) => {
      const progress = span === 0 ? 1 : Math.min((now - start) / span, 1)
      const eased = 1 - Math.pow(1 - progress, 3)
      const next = Math.round(origin + (target - origin) * eased)
      from.current = next
      setValue(next)
      if (progress < 1) frame = window.requestAnimationFrame(tick)
    }
    frame = window.requestAnimationFrame(tick)
    // The headline risk figure and the gauge arc both read off this counter,
    // so a stalled animation frame does not just drop the motion - it leaves a
    // wrong number on screen. Anywhere rAF is throttled or never runs (a
    // background tab, print, screen capture) the timer snaps it to the value.
    const settle = window.setTimeout(() => {
      window.cancelAnimationFrame(frame)
      from.current = target
      setValue(target)
    }, span + 120)
    return () => {
      window.cancelAnimationFrame(frame)
      window.clearTimeout(settle)
    }
  }, [target, duration])
  return value
}

function useActiveSection(refreshKey: string | undefined): string {
  const [active, setActive] = useState('mission')
  useEffect(() => {
    const ids = navSections.map((section) => section.id)
    let frame = 0
    const update = () => {
      frame = 0
      const anchor = window.scrollY + 168
      let next = 'mission'
      for (const id of ids) {
        const element = document.getElementById(id)
        if (element && element.offsetTop <= anchor) next = id
      }
      setActive(next)
    }
    const onScroll = () => {
      if (!frame) frame = window.requestAnimationFrame(update)
    }
    update()
    window.addEventListener('scroll', onScroll, { passive: true })
    return () => {
      window.removeEventListener('scroll', onScroll)
      if (frame) window.cancelAnimationFrame(frame)
    }
  }, [refreshKey])
  return active
}

function Topbar({ data, activeSection, onUpload, onBriefing, presentationMode, onPresentation, publicDemo, theme, onTheme }: { data: AnalysisPayload | undefined; activeSection: string; onUpload?: () => void; onBriefing: () => void; presentationMode: boolean; onPresentation: () => void; publicDemo: boolean; theme: ResolvedTheme; onTheme: () => void }) {
  const hash = data?.model.weights_sha256.slice(0, 12).toUpperCase().match(/.{1,4}/g)?.join(' · ') ?? 'LOADING'
  return (
    <header className="topbar">
      <div className="topbar-main">
        <a className="brand" href="#mission" aria-label="AEGIS mission control">
          <span className="brand-mark"><ShieldCheck size={23} strokeWidth={1.7} /></span>
          <span><strong>AEGIS</strong><small>NETWORK STATE LAB</small></span>
        </a>
        <div className="topbar-title">
          <div className="breadcrumb">NTRO <ChevronRight size={13} /> DEFENCE ANALYTICS <ChevronRight size={13} /> AEGIS</div>
          <h1>Network outlook</h1>
        </div>
        <div className="topbar-actions">
          <button
            className="button secondary theme-button"
            onClick={onTheme}
            title={`Switch to ${theme === 'dark' ? 'daylight' : 'night'} theme (T)`}
            aria-label={`Switch to ${theme === 'dark' ? 'daylight' : 'night'} theme`}
          >
            {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}<span>T</span>
          </button>
          <button className="button secondary presentation-button" onClick={onPresentation} title="Toggle presentation mode (P)">{presentationMode ? <Minimize2 size={15} /> : <Maximize2 size={15} />}{presentationMode ? 'Exit view' : 'Present'}<span>P</span></button>
          <button className="button secondary" onClick={onBriefing} title="Open the team briefing (B)"><MessageSquareText size={16} /> Briefing<span>B</span></button>
          {onUpload && <button className="button primary" onClick={onUpload} title="Analyse a local PCAP or CSV (U)"><FileUp size={16} /> Analyse traffic <span>U</span></button>}
        </div>
      </div>
      <div className="topbar-rail">
        <nav className="nav-rail" aria-label="Dashboard sections">
          {navSections.map((item) => {
            const Icon = item.icon
            return (
              <a
                className={activeSection === item.id ? 'nav-item active' : 'nav-item'}
                aria-current={activeSection === item.id ? 'true' : undefined}
                href={`#${item.id}`}
                key={item.id}
              >
                <Icon size={15} /><span>{item.label}</span>
              </a>
            )
          })}
        </nav>
        <div className="trust-rail">
          <span className="trust-chip ready"><span className="status-dot" /> Inference ready</span>
          <span className="trust-chip"><b>{publicDemo ? 'Server' : 'Local'}</b> inference</span>
          <span className="trust-chip"><b>{publicDemo ? 'Public demo' : 'Offline'}</b> network</span>
          <span className="trust-chip"><b>Verified</b> weights</span>
          <span className="trust-chip node"><TerminalSquare size={12} /> {publicDemo ? 'Read-only' : '127.0.0.1'}</span>
          <span className="trust-chip hash"><Binary size={12} /> {hash}</span>
        </div>
      </div>
    </header>
  )
}

function SignalTape({ data, monitoring }: { data: AnalysisPayload; monitoring: boolean }) {
  const publicDemo = data.delivery.mode === 'public-demo'
  const entries = [
    monitoring ? `MONITOR STREAMING` : `MONITOR HELD`,
    `STATE VECTOR ${data.feature_coverage.total}/${data.feature_coverage.total}`,
    `ROLLOUT K=${data.model.horizon_steps}`,
    `PEAK ${percentage.format(data.headline.peak_probability)}`,
    `STAGE ${data.headline.peak_stage.toUpperCase()}`,
    `WEIGHTS ${data.model.weights_sha256.slice(0, 8).toUpperCase()}`,
    publicDemo ? `PUBLIC REPLAY ONLY` : `INFERENCE OFFLINE`,
  ]
  return (
    <div className="signal-tape" aria-label="Current inference trace">
      <div className="signal-tape-label"><TerminalSquare size={13} /> RUNTIME</div>
      <div className="signal-tape-window"><div className="signal-tape-track">{[...entries, ...entries].map((entry, index) => <span key={`${entry}-${index}`}><i />{entry}</span>)}</div></div>
    </div>
  )
}

/* --- Threat arc ----------------------------------------------------------
   The headline gauge, drawn as one wide shallow arc so it can own a full band
   of the console instead of a corner of it. Geometry is fixed in a 1000x174
   user-space box and scaled by CSS, so every tick, the threshold marker and the
   travelling head all stay on the same curve at any width.

   Centre sits far below the viewBox: a 892.86 radius sweeping +-32.51 degrees
   is what puts the endpoints at (20,160) and (980,160) with the crown at y=20. */
const ARC_CX = 500
const ARC_CY = 912.86
const ARC_R = 892.86
const ARC_SPAN = 0.56751 // radians either side of vertical

function arcPoint(t: number, radius: number) {
  const phi = (t - 0.5) * 2 * ARC_SPAN
  return { x: ARC_CX + radius * Math.sin(phi), y: ARC_CY - radius * Math.cos(phi) }
}

const ARC_TICKS = Array.from({ length: 41 }, (_, index) => {
  const t = index / 40
  const major = index % 5 === 0
  const from = arcPoint(t, ARC_R - 10)
  const to = arcPoint(t, ARC_R - (major ? 32 : 20))
  return { t, major, from, to }
})

function ThreatArc({ value, threshold }: { value: number; threshold: number }) {
  const clamp = (n: number) => Math.min(Math.max(n, 0), 100) / 100
  const t = clamp(value)
  const gate = clamp(threshold)
  const head = arcPoint(t, ARC_R)
  const gateOuter = arcPoint(gate, ARC_R + 11)
  const gateInner = arcPoint(gate, ARC_R - 34)
  return (
    <svg className="threat-arc" viewBox="0 0 1000 174" preserveAspectRatio="xMidYMid meet" aria-hidden="true">
      <defs>
        <linearGradient id="arc-sweep" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stopColor="var(--cyan)" stopOpacity=".75" />
          <stop offset="52%" stopColor="var(--arc-color)" stopOpacity=".95" />
          <stop offset="100%" stopColor="var(--arc-color)" />
        </linearGradient>
        <filter id="arc-bloom" x="-20%" y="-80%" width="140%" height="320%">
          <feGaussianBlur stdDeviation="7" result="blur" />
          <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
        </filter>
      </defs>

      <path className="arc-track" d="M 20 160 A 892.86 892.86 0 0 1 980 160" pathLength={100} />

      <g className="arc-ticks">
        {ARC_TICKS.map((tick) => (
          <line
            key={tick.t}
            className={`${tick.major ? 'major' : ''} ${tick.t <= t ? 'lit' : ''}`}
            x1={tick.from.x}
            y1={tick.from.y}
            x2={tick.to.x}
            y2={tick.to.y}
          />
        ))}
      </g>

      <path
        className="arc-value"
        d="M 20 160 A 892.86 892.86 0 0 1 980 160"
        pathLength={100}
        strokeDasharray={`${t * 100} 100`}
        filter="url(#arc-bloom)"
      />

      <g className="arc-gate">
        <line x1={gateOuter.x} y1={gateOuter.y} x2={gateInner.x} y2={gateInner.y} />
        <circle cx={gateOuter.x} cy={gateOuter.y} r={3.4} />
      </g>

      <g className="arc-head" transform={`translate(${head.x} ${head.y})`} filter="url(#arc-bloom)">
        <circle className="halo" r={17} />
        <circle className="core" r={7.5} />
      </g>
    </svg>
  )
}

function MissionControl({ data, monitor, log }: { data: AnalysisPayload; monitor: React.ReactNode; log: React.ReactNode }) {
  const riskValue = Math.round(data.headline.peak_probability * 100)
  const counted = useCountUp(riskValue)
  return (
    <motion.div
      id="mission"
      className="mission-grid"
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.38, ease: [0.22, 1, 0.36, 1] }}
    >
      <section className="risk-command panel">
        <span className="hud-corner top-left" aria-hidden="true" /><span className="hud-corner bottom-right" aria-hidden="true" />
        <div className="panel-heading">
          <div><span className="eyebrow">K-step infiltration forecast</span><h2>Infiltration outlook</h2></div>
          <span className={`severity-chip ${data.headline.severity}`}>{data.headline.severity} signal</span>
        </div>
        <div className={`threat-stage ${data.headline.severity}`}>
          <ThreatArc value={counted} threshold={data.model.risk_threshold * 100} />
          <div className="risk-readout">
            <div className="readout-rule" aria-hidden="true"><i /><Crosshair size={13} /><i /></div>
            <strong>{counted}<sup>%</sup></strong>
            <span>Peak infiltration risk</span>
            <small>Alert threshold {percentage.format(data.model.risk_threshold)} · {data.model.horizon_steps}-step rollout</small>
          </div>
        </div>
        <div className="risk-brief">
          <div className="brief-cell">
            <span>Predicted phase</span>
            <strong>{data.headline.peak_stage}</strong>
          </div>
          <div className="brief-cell">
            <span>Model read</span>
            <p>{data.headline.summary}</p>
          </div>
          <div className="brief-cell">
            <span>Recommended action</span>
            <div className="action-line"><ArrowUpRight size={17} /> {data.headline.recommended_action}</div>
          </div>
        </div>
        <div className="evidence-note"><LockKeyhole size={15} /><span><b>{data.source.provenance.evidence_tier}</b> · {data.source.provenance.claim}</span></div>
      </section>

      {monitor}

      <MetricCard icon={<Activity />} label="Risk movement" value={`${data.headline.risk_delta >= 0 ? '+' : ''}${percentage.format(data.headline.risk_delta)}`} detail="Across the forecast horizon" tone={data.headline.risk_delta >= 0 ? 'warning' : 'positive'} />
      <MetricCard icon={<Radar />} label="Lead time" value={data.headline.first_alert_step ? `T+${Math.round(data.headline.first_alert_step * data.model.interval_seconds / 60)}m` : 'No alert'} detail={`Threshold ${percentage.format(data.model.risk_threshold)}`} tone="cyan" />
      <MetricCard icon={<BrainCircuit />} label="Stage confidence" value={percentage.format(data.headline.stage_confidence)} detail={data.headline.peak_stage} tone="violet" />
      <MetricCard icon={<DatabaseZap />} label="Traffic context" value={`${data.source.observed_windows}`} detail="Observed state windows" tone="neutral" />
      {log}
    </motion.div>
  )
}

function MetricCard({ icon, label, value, detail, tone }: { icon: React.ReactNode; label: string; value: string; detail: string; tone: string }) {
  return (
    <article className={`metric-card panel ${tone}`}>
      <div className="metric-icon">{icon}</div>
      <span>{label}</span>
      <strong>{value}</strong>
      <small>{detail}</small>
    </article>
  )
}

function LoadingState() {
  return <div className="loading-state"><div className="loader-mark"><ShieldCheck size={32} /></div><strong>Loading local world model</strong><span>Replaying network state transitions…</span></div>
}

function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div className="error-state">
      <Crosshair size={28} />
      <strong>Forecast console could not start</strong>
      <span>{message}</span>
      <button className="button secondary" onClick={onRetry}><RotateCw size={14} /> Retry connection</button>
    </div>
  )
}

export default App
