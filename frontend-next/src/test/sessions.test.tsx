// Expired sessions, another account in another tab, and navigation leaving nothing.
import { act, cleanup, render, renderHook, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes, useNavigate } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import ProtectedRoute from '@/components/auth/ProtectedRoute'
import Dashboard from '@/pages/Dashboard'
import Jobs from '@/pages/Jobs'
import { ApiError, request } from '@/api/client'
import { invalidateMe } from '@/lib/useMe'
import { TOKEN_KEY, useAccountWatch } from '@/lib/useAccountWatch'
import { getMe } from '@/api/me'

vi.mock('@/api/me', () => ({ getMe: vi.fn() }))

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

/** Every endpoint the two pages read. */
function serve(url: string) {
  if (url.includes('/jobs/page')) {
    return json({ items: [], total: 0, pages: 0, page: 1, per_page: 50, active: true,
      facets: { statuses: [], providers: [], destinations: [] } })
  }
  if (url.includes('day-counts')) return json({ completed: 0, failed: 0 })
  if (url.includes('control-center')) return json({ status_counts: {} })
  if (url.includes('maintenance')) return json({ error: 'forbidden' }, 403)
  return json([])
}

const fetchMock = vi.fn(async (url: string) => serve(url))
const tick = (ms = 0) => act(() => vi.advanceTimersByTimeAsync(ms))
const polls = () => fetchMock.mock.calls.filter(([url]) => url.includes('/jobs/page')).length

beforeEach(() => {
  localStorage.clear()
  localStorage.setItem(TOKEN_KEY, 'alice-token')
  invalidateMe()
  fetchMock.mockClear().mockImplementation(async (url) => serve(url))
  vi.stubGlobal('fetch', fetchMock)
  vi.mocked(getMe).mockReset().mockResolvedValue({ id: 'alice', preferred_language: 'en' } as never)
})
afterEach(() => { cleanup(); vi.useRealTimers(); vi.unstubAllGlobals() })

const guardedJobs = () => render(
  <MemoryRouter initialEntries={['/jobs']}>
    <Routes>
      <Route element={<ProtectedRoute />}><Route path="jobs" element={<Jobs />} /></Route>
      <Route path="login" element={<p>sign in</p>} />
    </Routes>
  </MemoryRouter>,
)

describe('sessions', () => {
  it('keeps the session through a lost network at start, then recovers', async () => {
    vi.useFakeTimers()
    vi.mocked(getMe).mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockRejectedValueOnce(new ApiError('Server error', 500, null, null))
    guardedJobs()
    await tick()
    expect(screen.getByRole('status').textContent).toContain('cannot be reached')
    await tick(5_000) // second attempt, a server error
    expect(localStorage.getItem(TOKEN_KEY)).toBe('alice-token')
    expect(screen.queryByText('sign in')).toBeNull()
    await tick(10_000)
    expect(screen.queryByRole('status')).toBeNull()
    expect(polls()).toBeGreaterThan(0)
  })

  it('signs out when the account is refused at start', async () => {
    vi.useFakeTimers()
    vi.mocked(getMe).mockRejectedValue(new ApiError('Forbidden', 403, null, null))
    guardedJobs()
    await tick()
    expect(screen.getByText('sign in')).toBeTruthy()
    expect(localStorage.getItem(TOKEN_KEY)).toBeNull()
    expect(vi.getTimerCount()).toBe(0)
  })

  it('leaves for the sign-in page and stops polling once the session expires', async () => {
    vi.useFakeTimers()
    guardedJobs()
    await tick()
    fetchMock.mockImplementation(async () => json({ error: 'expired' }, 401))
    await tick(5_000)
    expect(screen.getByText('sign in')).toBeTruthy()
    expect(localStorage.getItem(TOKEN_KEY)).toBeNull()
    const after = fetchMock.mock.calls.length
    await tick(120_000)
    expect(fetchMock.mock.calls.length).toBe(after)
    expect(vi.getTimerCount()).toBe(0)
  })

  it('keeps the new token when a request of the old one is refused', async () => {
    let refuse = () => {}
    fetchMock.mockImplementation(() => new Promise((resolve) => { refuse = () => resolve(json({}, 401)) }))
    const late = request('/api/v2/jobs/page').catch((e: { status: number }) => e.status)
    localStorage.setItem(TOKEN_KEY, 'bob-token')
    refuse()
    expect(await late).toBe(401)
    expect(localStorage.getItem(TOKEN_KEY)).toBe('bob-token')
  })

  it('starts over when another tab signs in with another account only', async () => {
    const reload = vi.fn()
    renderHook(() => useAccountWatch('alice', reload))
    const change = async () => {
      window.dispatchEvent(new StorageEvent('storage', { key: TOKEN_KEY }))
      await act(async () => {})
    }
    await change() // same user, new token
    expect(reload).not.toHaveBeenCalled()
    vi.mocked(getMe).mockResolvedValue({ id: 'bob' } as never)
    await change()
    expect(reload).toHaveBeenCalledTimes(1)
  })
})

describe('navigation', () => {
  it('leaves no timer or listener behind, however often pages are visited', async () => {
    vi.useFakeTimers()
    const listeners = new Map<string, number>()
    for (const target of [window, document]) {
      const add = target.addEventListener.bind(target)
      const remove = target.removeEventListener.bind(target)
      vi.spyOn(target, 'addEventListener').mockImplementation((type: string, fn, options) => {
        listeners.set(type, (listeners.get(type) ?? 0) + 1)
        add(type, fn as EventListener, options)
      })
      vi.spyOn(target, 'removeEventListener').mockImplementation((type: string, fn, options) => {
        listeners.set(type, (listeners.get(type) ?? 0) - 1)
        remove(type, fn as EventListener, options)
      })
    }
    let go: (path: string) => void = () => {}
    function Nav() { go = useNavigate(); return null }
    render(
      <MemoryRouter initialEntries={['/other']}>
        <Nav />
        <Routes>
          <Route path="jobs" element={<Jobs />} />
          <Route path="dashboard" element={<Dashboard />} />
          <Route path="other" element={<p>other</p>} />
        </Routes>
      </MemoryRouter>,
    )
    const visit = async (path: string) => { await act(async () => go(path)); await tick() }
    for (let i = 0; i < 25; i++) {
      await visit('/jobs')
      await visit('/dashboard')
      await visit('/other')
    }
    expect(vi.getTimerCount()).toBe(0)
    expect([...listeners].filter(([, count]) => count !== 0)).toEqual([])
    const before = polls()
    await tick(120_000)
    expect(polls()).toBe(before)
    vi.restoreAllMocks()
  })
})
