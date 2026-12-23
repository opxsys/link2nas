// The polling rules, with simulated time.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPoller } from '@/lib/polling/poller'
import type { PollReason, PollResult } from '@/lib/polling/poller'

let visibility: DocumentVisibilityState = 'visible'
Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => visibility })

function setVisibility(state: DocumentVisibilityState) {
  visibility = state
  document.dispatchEvent(new Event('visibilitychange'))
}

/** A server whose answers the test controls. */
let calls: Array<{ at: number; reason: PollReason; signal: AbortSignal }> = []
let next: (signal: AbortSignal) => Promise<PollResult>
let running = 0
let mostAtOnce = 0
let pollers: Array<ReturnType<typeof createPoller>> = []

function start() {
  const poller = createPoller(async (signal, reason) => {
    calls.push({ at: Date.now(), reason, signal })
    mostAtOnce = Math.max(mostAtOnce, ++running)
    signal.addEventListener('abort', () => { running-- }, { once: true })
    try {
      return await next(signal)
    } finally {
      if (!signal.aborted) running--
    }
  })
  pollers.push(poller)
  void poller.run('start')
  return poller
}

const answer = (active: boolean, after = 0) => () =>
  new Promise<PollResult>((resolve) => {
    if (after) setTimeout(() => resolve({ active }), after)
    else resolve({ active })
  })
const failure = () => Promise.reject(new TypeError('Failed to fetch'))
const never = (signal: AbortSignal) =>
  new Promise<PollResult>((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)))
const pass = (ms: number) => vi.advanceTimersByTimeAsync(ms)
const times = () => calls.map((call) => call.at / 1000)

beforeEach(() => {
  vi.useFakeTimers({ now: 0 })
  visibility = 'visible'
  calls = []
  running = 0
  mostAtOnce = 0
  next = answer(true)
})
afterEach(() => {
  pollers.forEach((poller) => poller.stop())
  pollers = []
  vi.useRealTimers()
})

describe('pace', () => {
  it('asks 5 s after each answer while active, 30 s otherwise', async () => {
    start()
    await pass(10_000)
    expect(times()).toEqual([0, 5, 10])
    next = answer(false)
    await pass(65_000)
    expect(times()).toEqual([0, 5, 10, 15, 45, 75])
  })

  it('counts from the answer, and never overlaps a slow one', async () => {
    next = answer(true, 12_000)
    start()
    await pass(50_000)
    expect(times()).toEqual([0, 17, 34])
    expect(mostAtOnce).toBe(1)
  })

  it('gives up on a request after 30 s and carries on', async () => {
    next = never
    start()
    await pass(36_000)
    expect(times()).toEqual([0, 35])
    expect(calls[0].signal.reason).toBe('timeout')
  })

  it('backs off on repeated failures, up to 60 s, then recovers', async () => {
    next = failure
    start()
    await pass(200_000)
    expect(times()).toEqual([0, 5, 15, 35, 75, 135, 195])
    next = answer(true)
    await pass(65_000)
    expect(times().slice(7)).toEqual([255, 260, 265])
  })

  it('asks again no later than the deadline given', async () => {
    next = async () => ({ active: false, maxDelayMs: 7_000 })
    start()
    await pass(14_000)
    expect(times()).toEqual([0, 7, 14])
  })
})

describe('tab, network and requests', () => {
  it('stops while hidden and asks at once on return', async () => {
    start()
    await pass(1_000)
    setVisibility('hidden')
    await pass(600_000)
    expect(calls).toHaveLength(1)
    expect(vi.getTimerCount()).toBe(0)
    setVisibility('visible')
    await pass(0)
    expect(calls.map((c) => c.reason)).toEqual(['start', 'resume'])
    await pass(5_000)
    expect(calls).toHaveLength(3)
  })

  it('asks at once when the network comes back', async () => {
    next = failure
    start()
    await pass(100_000)
    next = answer(true)
    const before = calls.length
    window.dispatchEvent(new Event('online'))
    await pass(0)
    expect(calls).toHaveLength(before + 1)
    await pass(5_000)
    expect(calls).toHaveLength(before + 2)
  })

  it('cancels the request in flight when a newer one is asked', async () => {
    next = never
    const poller = start()
    await pass(1_000)
    next = answer(true)
    await poller.run('manual')
    expect(calls[0].signal.reason).toBe('superseded')
    expect(mostAtOnce).toBe(1)
    await pass(5_000)
    expect(times()).toEqual([0, 1, 6])
  })

  it('leaves no timer, request or listener once stopped', async () => {
    const remove = vi.spyOn(document, 'removeEventListener')
    next = never
    const poller = start()
    poller.stop()
    await pass(0)
    expect(calls[0].signal.aborted).toBe(true)
    expect(vi.getTimerCount()).toBe(0)
    expect(remove).toHaveBeenCalledWith('visibilitychange', expect.any(Function))
    setVisibility('visible')
    window.dispatchEvent(new Event('online'))
    await poller.run('manual')
    expect(calls).toHaveLength(1)
  })
})
