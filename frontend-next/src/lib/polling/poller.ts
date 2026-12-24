// One request at a time, each scheduled after the previous answer.
export const ACTIVE_MS = 5_000
export const IDLE_MS = 30_000
export const MAX_BACKOFF_MS = 60_000
export const REQUEST_TIMEOUT_MS = 30_000

/** 'sync' follows an action or a magnet: silent, like 'poll'. */
export type PollReason = 'start' | 'poll' | 'resume' | 'manual' | 'sync'

export interface PollResult {
  /** True while something is expected to change by itself. */
  active: boolean
  /** Ask again no later than this, whatever the pace (change of day). */
  maxDelayMs?: number
}

/**
 * The task must give up when its signal aborts. The reason is 'superseded' (a
 * newer request, or the page is gone) or 'timeout'.
 */
export type PollTask = (signal: AbortSignal, reason: PollReason) => Promise<PollResult>

export function createPoller(task: PollTask) {
  let timer: number | undefined
  let current: AbortController | null = null
  let last: PollResult = { active: true }
  let failures = 0
  let stopped = false
  const hidden = () => document.visibilityState === 'hidden'

  function schedule() {
    window.clearTimeout(timer)
    if (stopped || current || hidden()) return
    const pace = last.active ? ACTIVE_MS : IDLE_MS
    // Repeated failures: 5, 10, 20, 40 then 60 s, never faster than the normal pace.
    const delay = failures
      ? Math.max(pace, Math.min(ACTIVE_MS * 2 ** (failures - 1), MAX_BACKOFF_MS))
      : Math.min(pace, last.maxDelayMs ?? pace)
    timer = window.setTimeout(() => void run('poll'), delay)
  }

  async function run(reason: PollReason): Promise<void> {
    if (stopped) return
    window.clearTimeout(timer)
    current?.abort('superseded')
    const mine = new AbortController()
    current = mine
    const timeout = window.setTimeout(() => mine.abort('timeout'), REQUEST_TIMEOUT_MS)
    try {
      const result = await task(mine.signal, reason)
      if (current !== mine) return
      last = result
      failures = 0
    } catch {
      // The task reports its own errors; here they only slow the pace down.
      if (current === mine) failures += 1
    } finally {
      window.clearTimeout(timeout)
      if (current === mine) {
        current = null
        schedule()
      }
    }
  }

  function onVisibility() {
    if (hidden()) window.clearTimeout(timer)
    else void run('resume')
  }
  function onOnline() {
    failures = 0
    if (!hidden()) void run('resume')
  }
  document.addEventListener('visibilitychange', onVisibility)
  window.addEventListener('online', onOnline)

  return {
    run,
    stop() {
      stopped = true
      window.clearTimeout(timer)
      current?.abort('superseded')
      current = null
      document.removeEventListener('visibilitychange', onVisibility)
      window.removeEventListener('online', onOnline)
    },
  }
}

export const superseded = (signal: AbortSignal) => signal.aborted && signal.reason === 'superseded'
