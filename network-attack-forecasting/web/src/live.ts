// Live monitoring: plays a traffic timeline forward one window at a time.
//
// Each tick is a real inference pass on the server - the traffic up to that
// window goes through the world model and comes back with a fresh forecast, so
// the future half of the monitor chart is re-predicted as the past half grows.
// Nothing is extrapolated in the browser.
//
// The timeline is either a bundled replay scenario or a capture the operator
// uploaded; both answer the same endpoint contract, so this hook does not know
// the difference.
//
// Every piece of state here is tagged with the timeline it belongs to and read
// back through that tag. Switching scenario, horizon, or uploaded capture then
// needs no reset pass at all: the old timeline's frame, error, and cursor stop
// matching and simply stop being read.

import { useCallback, useEffect, useRef, useState } from 'react'
import { getLive } from './api'
import { sourceKey } from './types'
import type { AnalysisPayload, MonitorSource } from './types'

export const LIVE_SPEEDS = [
  { id: '1x', label: '1×', intervalMs: 2400 },
  { id: '2x', label: '2×', intervalMs: 1200 },
  { id: '4x', label: '4×', intervalMs: 600 },
] as const

export type LiveSpeed = (typeof LIVE_SPEEDS)[number]['id']

export interface LiveFeed {
  data: AnalysisPayload | null
  error: string | null
  /** True once a tick has landed, so the panel can stay on the previous frame until then. */
  streaming: boolean
  /** Jump to a window and hold there, whether or not the stream is running. */
  seek: (cursor: number) => void
  /** Picks the stream back up after a failed tick, from the window it stopped on. */
  resume: () => void
}

interface Tagged<T> {
  timeline: string
  value: T
}

function read<T>(box: Tagged<T> | null, timeline: string): T | null {
  return box && box.timeline === timeline ? box.value : null
}

/**
 * Poll the live endpoint while `active`, advancing the cursor each tick.
 *
 * The next cursor is taken from the response rather than counted locally, so a
 * slow tick delays the stream instead of desynchronising it, and the timeline
 * wraps back to its first playable window when it runs out of traffic.
 */
export function useLiveFeed(
  source: MonitorSource,
  steps: number,
  active: boolean,
  speed: LiveSpeed,
): LiveFeed {
  const timeline = `${sourceKey(source)}|${steps}`
  const [frame, setFrame] = useState<Tagged<AnalysisPayload> | null>(null)
  const [failure, setFailure] = useState<Tagged<string> | null>(null)
  const [ticked, setTicked] = useState<Tagged<boolean> | null>(null)
  // Requests that are not "keep streaming": a seek, or a resume after a failed
  // tick. The polling effect's own dependencies do not change for either, so
  // this counter is what re-runs it.
  const [command, setCommand] = useState<Tagged<number> | null>(null)
  // Survives pause and seek so the stream picks up where the operator left it.
  const cursor = useRef<Tagged<number | null> | null>(null)
  const interval = LIVE_SPEEDS.find((option) => option.id === speed)?.intervalMs ?? 1200

  const requests = read(command, timeline) ?? 0

  const request = useCallback(
    (at?: number) => {
      if (at !== undefined) {
        // Set before the effect re-runs so the very next fetch uses it; any tick
        // still in flight is cancelled by that effect's cleanup.
        cursor.current = { timeline, value: at }
      }
      setFailure(null)
      setCommand((previous) => ({
        timeline,
        value: (previous && previous.timeline === timeline ? previous.value : 0) + 1,
      }))
    },
    [timeline],
  )

  const seek = useCallback((position: number) => request(position), [request])
  // The cursor is deliberately left alone: monitoring continues from the window
  // the feed died on rather than rewinding to the start.
  const resume = useCallback(() => request(), [request])

  useEffect(() => {
    // Nothing has been asked for yet: the scenario query or the upload response
    // is already showing a payload, so there is no reason to fetch over it.
    if (!active && requests === 0) return
    let cancelled = false
    let timer = 0

    const tick = async () => {
      try {
        const at = cursor.current?.timeline === timeline ? cursor.current.value : null
        const next = await getLive(source, steps, at)
        if (cancelled) return
        setFrame({ timeline, value: next })
        setFailure(null)
        setTicked({ timeline, value: active })
        const position = next.live
        if (!active) {
          // A seek while paused fetches exactly one frame and holds it.
          cursor.current = { timeline, value: position ? position.cursor : at }
          return
        }
        cursor.current = {
          timeline,
          value: position ? (position.at_end ? position.start_cursor : position.cursor + 1) : null,
        }
        timer = window.setTimeout(() => void tick(), interval)
      } catch (unavailable) {
        if (cancelled) return
        // A failed tick stops the stream rather than hammering a server that is
        // already unhappy; the panel surfaces the message with a resume control.
        setFailure({
          timeline,
          value:
            unavailable instanceof Error
              ? unavailable.message
              : 'Live monitor lost the local feed.',
        })
        setTicked({ timeline, value: false })
      }
    }

    void tick()
    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
    // `source` is rebuilt each render but identified by `timeline`, which is
    // derived from it; listing it would restart the stream every render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active, timeline, interval, requests, steps])

  return {
    data: read(frame, timeline),
    error: read(failure, timeline),
    streaming: active && (read(ticked, timeline) ?? false),
    seek,
    resume,
  }
}
