import { render, cleanup } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { REPORT_EVERY_MS, reportActivity, resetActivity, useActivityHeartbeat } from '@/lib/sessionActivity'
import { TOKEN_KEY, useAccountWatch } from '@/lib/useAccountWatch'
import { request } from '@/api/client'

const sent: { path: string; headers: Record<string, string> }[] = []
const activity = () => sent.filter((call) => call.path === '/api/v2/auth/activity').length

function Page({ signedIn = true }: { signedIn?: boolean }) {
  useActivityHeartbeat(signedIn)
  return null
}

function Watcher() {
  useAccountWatch('u1')
  return null
}

beforeEach(() => {
  vi.useFakeTimers()
  sent.length = 0
  localStorage.setItem(TOKEN_KEY, 't')
  vi.stubGlobal('fetch', vi.fn(async (path: string, init: RequestInit) => {
    sent.push({ path, headers: init.headers as Record<string, string> })
    return new Response(null, { status: 204 })
  }))
})

afterEach(() => {
  cleanup()
  resetActivity()
  localStorage.clear()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

describe('session activity', () => {
  it('every request of the interface says where it comes from', async () => {
    await request('/api/v2/jobs/page')
    expect(sent[0].headers['X-Link2NAS-Client']).toBe('web')
  })

  it('reports a gesture at once, then at most once a minute, including the last one', () => {
    render(<Page />)
    window.dispatchEvent(new Event('keydown'))
    expect(activity()).toBe(1)
    vi.advanceTimersByTime(REPORT_EVERY_MS / 2)
    window.dispatchEvent(new Event('pointerdown'))
    window.dispatchEvent(new Event('wheel'))
    expect(activity()).toBe(1)
    vi.advanceTimersByTime(REPORT_EVERY_MS / 2)
    expect(activity()).toBe(2)
    vi.advanceTimersByTime(10 * REPORT_EVERY_MS)
    expect(activity()).toBe(2)
  })

  it('reports nothing without a gesture, when signed out, or without a token', () => {
    render(<Page />)
    vi.advanceTimersByTime(10 * REPORT_EVERY_MS)
    cleanup()
    render(<Page signedIn={false} />)
    window.dispatchEvent(new Event('keydown'))
    localStorage.clear()
    reportActivity()
    expect(activity()).toBe(0)
  })

  it('a tab leaves when another one removes the session', () => {
    const expired = vi.fn()
    window.addEventListener('auth-expired', expired)
    render(<Watcher />)
    localStorage.removeItem(TOKEN_KEY)
    window.dispatchEvent(new StorageEvent('storage', { key: TOKEN_KEY }))
    window.removeEventListener('auth-expired', expired)
    expect(expired).toHaveBeenCalledTimes(1)
  })
})
