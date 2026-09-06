import { CircleAlert, Info, ScrollText, TriangleAlert } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import type { MonitorEvent } from '../types'

const LEVEL_ICON = { info: Info, warn: TriangleAlert, alert: CircleAlert } as const

// Enough to scroll back through several minutes of replay without letting a
// long unattended stream grow the DOM without bound.
const MAX_LINES = 240

interface LogLine extends MonitorEvent {
  key: string
}

/**
 * The running log of what the model saw, window by window.
 *
 * Each payload carries the lines for its own window, so this accumulates rather
 * than recomputes: playing forward appends, and pausing or seeking leaves what
 * is already there alone. Lines are keyed by window timestamp so re-requesting
 * a window - a seek back, a paused re-render, a wrapped replay - cannot
 * duplicate it.
 *
 * Loading a different timeline should start a fresh log, and the caller does
 * that by keying this component on the timeline: the accumulated lines are
 * component state, so a remount clears them without a reset pass.
 */
export function MonitorLog({
  events,
  streaming,
}: {
  events: MonitorEvent[]
  streaming: boolean
}) {
  const [lines, setLines] = useState<LogLine[]>([])
  const seen = useRef(new Set<string>())
  const viewport = useRef<HTMLDivElement>(null)
  const pinned = useRef(true)

  useEffect(() => {
    const fresh = events.filter((event) => !seen.current.has(`${event.timestamp}|${event.code}`))
    if (fresh.length === 0) return
    for (const event of fresh) seen.current.add(`${event.timestamp}|${event.code}`)
    setLines((current) =>
      [...current, ...fresh.map((event) => ({ ...event, key: `${event.timestamp}|${event.code}` }))].slice(-MAX_LINES),
    )
  }, [events])

  // Follow the tail, but stop fighting an operator who has scrolled up to read
  // something. Scrolling back to the bottom re-arms the follow.
  useEffect(() => {
    const element = viewport.current
    if (element && pinned.current) element.scrollTop = element.scrollHeight
  }, [lines])

  const onScroll = () => {
    const element = viewport.current
    if (!element) return
    pinned.current = element.scrollHeight - element.scrollTop - element.clientHeight < 24
  }

  return (
    <section className="panel log-panel" id="monitor-log">
      <div className="panel-heading compact">
        <div>
          <span className="eyebrow">Window-by-window inference trace</span>
          <h2>Monitor log</h2>
        </div>
        <div className={streaming ? 'log-count streaming' : 'log-count'}>
          <ScrollText size={13} /> {lines.length} {lines.length === 1 ? 'line' : 'lines'}
        </div>
      </div>
      <div className="log-viewport" ref={viewport} onScroll={onScroll} role="log" aria-label="Monitor log">
        {lines.length === 0 ? (
          <p className="log-empty">Play the timeline, or scrub to a window, to trace what the model reads there.</p>
        ) : (
          lines.map((line) => {
            const Icon = LEVEL_ICON[line.level]
            return (
              <div className={`log-line ${line.level}`} key={line.key}>
                <time>{new Date(line.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</time>
                <Icon size={11} />
                <code>{line.code}</code>
                <span>{line.message}</span>
              </div>
            )
          })
        )}
      </div>
    </section>
  )
}
