// The Dashboard: aggregates and one page of jobs, never the whole list.
import { act, cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Dashboard from '@/pages/Dashboard'
import { localDayBounds } from '@/pages/Dashboard/dashboard.api'
import { invalidateMe } from '@/lib/useMe'
import { publishMagnetJob } from '@/lib/magnetChannel'
import { getJobDayCounts, listJobPage } from '@/api/jobs'
import { getMe } from '@/api/me'

vi.mock('@/api/me', () => ({ getMe: vi.fn() }))
vi.mock('@/api/system', () => ({ getControlCenter: vi.fn(async () => ({ status_counts: { running: 2, queued: 1 } })) }))
vi.mock('@/api/admin-maintenance', () => ({ getMaintenanceStatus: vi.fn(async () => null) }))
vi.mock('@/api/provider-configs', () => ({ listProviderConfigs: vi.fn(async () => []) }))
vi.mock('@/api/destination-configs', () => ({ listDestinationConfigs: vi.fn(async () => []) }))
// Only these two exist: any other job call would fail the test.
vi.mock('@/api/jobs', () => ({ listJobPage: vi.fn(), getJobDayCounts: vi.fn() }))
vi.mock('@/pages/Dashboard/DashboardConfigGrid', () => ({ default: () => null }))

const item = (n: number) => ({
  id: `job-${n}`, name: `Release ${n}`, status: 'completed', provider_name: 'realdebrid',
  destination_name: n === 1 ? null : 'local', created_at: '2026-01-01T00:00:00+00:00',
})

// Node honours a time zone changed while running; the app's types do not include Node's.
declare const process: { env: Record<string, string | undefined> }

const realZone = process.env.TZ
const card = (label: string) => screen.getByText(label).parentElement!.textContent

beforeEach(() => {
  localStorage.clear()
  invalidateMe()
  vi.mocked(getMe).mockResolvedValue({ id: 'alice', preferred_language: 'en' } as never)
  vi.mocked(listJobPage).mockReset().mockResolvedValue(
    { items: Array.from({ length: 25 }, (_, i) => item(i + 1)), active: true } as never)
  vi.mocked(getJobDayCounts).mockReset().mockResolvedValue({ completed: 7, failed: 3 })
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
  process.env.TZ = realZone
})

const open = () => render(<MemoryRouter><Dashboard /></MemoryRouter>)

describe('dashboard', () => {
  it('shows the server counts and the ten last updated jobs', async () => {
    open()
    await screen.findByText('Release 10')
    expect(screen.queryByText('Release 11')).toBeNull()
    expect(listJobPage).toHaveBeenCalledWith('sort=updated_at&order=desc&per_page=25', expect.any(AbortSignal))
    expect(card('Completed Today')).toContain('7')
    expect(card('Failed Today')).toContain('3')
    expect(card('Active Jobs')).toContain('3')
  })

  it('asks again on each poll, with the bounds of the new day after midnight', async () => {
    process.env.TZ = 'Europe/Paris'
    vi.useFakeTimers({ now: new Date('2026-03-28T22:59:58Z') })
    open()
    await act(() => vi.advanceTimersByTimeAsync(0))
    expect(vi.mocked(getJobDayCounts).mock.lastCall).toEqual(['2026-03-27T23:00:00.000Z', '2026-03-28T23:00:00.000Z', expect.any(AbortSignal)])
    await act(() => vi.advanceTimersByTimeAsync(5000))
    expect(vi.mocked(getJobDayCounts).mock.lastCall).toEqual(['2026-03-28T23:00:00.000Z', '2026-03-29T22:00:00.000Z', expect.any(AbortSignal)])
    expect(listJobPage).toHaveBeenCalledTimes(2)
  })

  it('refreshes when another tab adds a magnet', async () => {
    open()
    await screen.findByText('Release 1')
    publishMagnetJob('alice', 'job-99')
    await vi.waitFor(() => expect(listJobPage).toHaveBeenCalledTimes(2))
  })
})

describe('local day bounds', () => {
  it.each([
    ['UTC', '2026-06-15T12:00:00Z', '2026-06-15T00:00:00.000Z', '2026-06-16T00:00:00.000Z'],
    ['Europe/Paris', '2026-10-25T12:00:00Z', '2026-10-24T22:00:00.000Z', '2026-10-25T23:00:00.000Z'],
    ['America/Santiago', '2026-09-06T12:00:00Z', '2026-09-06T04:00:00.000Z', '2026-09-07T03:00:00.000Z'],
    ['America/Havana', '2026-11-01T12:00:00Z', '2026-11-01T04:00:00.000Z', '2026-11-02T05:00:00.000Z'],
    ['Asia/Kolkata', '2025-12-31T18:30:00Z', '2025-12-31T18:30:00.000Z', '2026-01-01T18:30:00.000Z'],
    ['Pacific/Kiritimati', '2026-12-31T09:59:59Z', '2026-12-30T10:00:00.000Z', '2026-12-31T10:00:00.000Z'],
  ])('%s', (zone, now, since, until) => {
    process.env.TZ = zone
    expect(localDayBounds(new Date(now))).toEqual({ since, until })
  })
})
