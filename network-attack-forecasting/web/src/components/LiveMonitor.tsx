import { CirclePause, CirclePlay, RotateCw, SignalHigh, SkipBack, TriangleAlert, Upload } from 'lucide-react'
import { Suspense, lazy } from 'react'
import { LIVE_SPEEDS } from '../live'
import type { LiveSpeed } from '../live'
import type { AnalysisPayload, MonitorSource } from '../types'

const MonitorChart = lazy(() => import('./AnalysisCharts').then((module) => ({ default: module.MonitorChart })))

interface LiveMonitorPanelProps {
  data: AnalysisPayload
  source: MonitorSource
  active: boolean
  streaming: boolean
  error: string | null
  speed: LiveSpeed
  publicDemo: boolean
  onToggle: () => void
  onSpeed: (speed: LiveSpeed) => void
  onSeek: (cursor: number) => void
  onRetry: () => void
}

export function LiveMonitorPanel({
  data,
  source,
  active,
  streaming,
  error,
  speed,
  publicDemo,
  onToggle,
  onSpeed,
  onSeek,
  onRetry,
}: LiveMonitorPanelProps) {
  const cursor = data.live
  // Without a cursor the payload is the timeline's own landing frame; the
  // scrubber stays disabled until a tick tells it where the ends are.
  const first = cursor?.start_cursor ?? 0
  const last = cursor?.max_cursor ?? 0
  const position = cursor?.cursor ?? 0
  const span = Math.max(last - first, 1)
  const progress = cursor ? Math.min(Math.max((position - first) / span, 0), 1) : 0
  const windows = last - first + 1
  const clock = new Date(data.source.latest_timestamp).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
  const uploaded = source.kind === 'session'

  return (
    <section className="forecast-panel panel" id="forecast">
      <span className="hud-corner top-right" aria-hidden="true" /><span className="hud-corner bottom-left" aria-hidden="true" />
      <div className="panel-heading compact">
        <div>
          <span className="eyebrow">
            {uploaded ? <><Upload size={10} /> {source.name}</> : 'Monitored history · projected horizon'}
          </span>
          <h2>Live forecast monitor</h2>
        </div>
        <div className="live-controls">
          <button
            className="live-step"
            onClick={() => onSeek(first)}
            disabled={!cursor || position === first}
            title="Jump back to the first playable window"
            aria-label="Jump to the start of the timeline"
          >
            <SkipBack size={13} />
          </button>
          <button
            className={active ? 'live-toggle running' : 'live-toggle'}
            onClick={onToggle}
            aria-pressed={active}
            title={active ? 'Pause the monitor (L)' : 'Play this timeline forward (L)'}
          >
            {active ? <CirclePause size={14} /> : <CirclePlay size={14} />}
            {active ? 'Pause' : 'Go live'}
          </button>
          <div className="live-speed" role="group" aria-label="Playback speed">
            {LIVE_SPEEDS.map((option) => (
              <button
                key={option.id}
                className={speed === option.id ? 'active' : ''}
                onClick={() => onSpeed(option.id)}
                title={`One window every ${(option.intervalMs / 1000).toFixed(1)}s`}
              >
                {option.label}
              </button>
            ))}
          </div>
          <div className={streaming ? 'live-pill live' : 'live-pill'}>
            <span /> {streaming ? 'LIVE' : publicDemo ? 'SERVER REPLAY' : 'LOCAL INFERENCE'}
          </div>
        </div>
      </div>

      <Suspense fallback={<div className="chart-skeleton"><span /></div>}>
        <MonitorChart data={data} />
      </Suspense>

      <div className="scrubber">
        <input
          type="range"
          min={first}
          max={last}
          value={position}
          disabled={!cursor}
          onChange={(event) => onSeek(event.target.valueAsNumber)}
          aria-label="Scrub through the traffic timeline"
          aria-valuetext={`Window ${position - first + 1} of ${windows}`}
          style={{ '--scrub': `${progress * 100}%` } as React.CSSProperties}
        />
      </div>

      {error ? (
        <div className="live-status error">
          <TriangleAlert size={13} />
          <span>{error}</span>
          <button onClick={onRetry}><RotateCw size={12} /> Resume</button>
        </div>
      ) : (
        <div className="live-status">
          <SignalHigh size={13} />
          <span>
            {cursor
              ? `Window ${position - first + 1} of ${windows} · ${clock}`
              : `${uploaded ? 'Uploaded capture' : 'Replay start'} · ${data.source.observed_windows} windows · ${clock}`}
          </span>
          <b>{active ? 'Re-forecasting every window' : 'Forecast held at this window'}</b>
        </div>
      )}
    </section>
  )
}
