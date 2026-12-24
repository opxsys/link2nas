// What polling renders again, what it reloads, and what it leaves alone.
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Jobs from '@/pages/Jobs'
import { invalidateMe } from '@/lib/useMe'
import { keepUnchanged } from '@/lib/keepUnchanged'
import { getJob, listJobPage } from '@/api/jobs'
import { getMe } from '@/api/me'
import type { JobListItem, JobPage, RealJob } from '@/api/jobs'

const rendered = vi.hoisted(() => ({ badges: [] as string[], sheet: 0 }))
vi.mock('@/api/me', () => ({ getMe: vi.fn() }))
vi.mock('@/api/provider-configs', () => ({ listProviderConfigs: vi.fn(async () => [{ is_enabled: true }]) }))
vi.mock('@/api/jobs', () => ({ listJobPage: vi.fn(), getJob: vi.fn() }))
// One badge per row: it counts the rows rendered again.
vi.mock('@/components/status/StatusBadge', () => ({
  default: ({ status }: { status: string }) => { rendered.badges.push(status); return <span>{status}</span> },
}))
vi.mock('@/pages/Jobs/JobDetailsSheet', async () => {
  const { memo } = await import('react')
  return {
    default: memo(({ job }: { job: RealJob }) => {
      rendered.sheet++
      return <aside>details of {job.id} <input aria-label="note" /></aside>
    }),
  }
})

const item = (n: number, extra: Partial<JobListItem> = {}): JobListItem => ({
  id: `job-${n}`, name: `Release ${n}`, source_type: 'magnet', status: 'completed',
  provider_name: 'realdebrid', provider_profile_name: 'main', destination_name: null,
  destination_profile_name: null, destination_status: null, destination_progress: 0, files_count: 1,
  filesize: 100, progress: 100, created_at: '2026-01-01T00:00:00+00:00',
  updated_at: '2026-01-01T00:00:00+00:00', ...extra,
})

let items: JobListItem[]
let active: boolean
let details: Record<string, Partial<RealJob>>
const answer = (): JobPage => ({
  // A new copy each time, as parsed from the network.
  items: structuredClone(items), total: items.length, page: 1, per_page: 50, pages: 1, active,
  sort: 'created_at', order: 'desc',
  facets: { statuses: [], providers: [], destinations: [] },
})

const tick = (ms = 0) => act(() => vi.advanceTimersByTimeAsync(ms))
const open = async () => {
  const view = render(<MemoryRouter initialEntries={['/jobs']}><Jobs /></MemoryRouter>)
  await tick()
  return view
}
const select = async (n: number) => { fireEvent.click(screen.getByText(`Release ${n}`)); await tick() }
const reset = () => { rendered.badges.length = 0; rendered.sheet = 0 }
const detailCalls = () => vi.mocked(getJob).mock.calls.length

beforeEach(() => {
  vi.useFakeTimers()
  localStorage.clear()
  invalidateMe()
  items = [item(1), item(2), item(3)]
  active = true
  details = {}
  reset()
  vi.mocked(getMe).mockResolvedValue({ id: 'alice', preferred_language: 'en' } as never)
  vi.mocked(listJobPage).mockReset().mockImplementation(async () => answer())
  vi.mocked(getJob).mockReset().mockImplementation(async (id) =>
    ({ id, status: 'completed', ...details[id] }) as RealJob)
})
afterEach(() => { cleanup(); vi.useRealTimers() })

describe('rendering', () => {
  it('renders nothing again when the answer says the same', async () => {
    await open()
    await select(2)
    reset()
    await tick(15_000)
    expect(listJobPage).toHaveBeenCalledTimes(4)
    expect(rendered.badges).toEqual([])
    expect(rendered.sheet).toBe(0)
  })

  it('renders only the row that changed', async () => {
    await open()
    reset()
    items[1] = item(2, { status: 'failed' })
    await tick(5_000)
    expect(rendered.badges).toEqual(['failed'])
  })

  it('keeps the focus and the text typed in the panel while polling', async () => {
    await open()
    await select(2)
    const note = screen.getByLabelText('note') as HTMLInputElement
    note.focus()
    fireEvent.change(note, { target: { value: 'half typed' } })
    items[0] = item(1, { status: 'failed' })
    await tick(10_000)
    expect(document.activeElement).toBe(note)
    expect(note.value).toBe('half typed')
  })
})

describe('details', () => {
  it('are not asked again for a finished job that does not change', async () => {
    await open()
    await select(2)
    await tick(60_000)
    expect(detailCalls()).toBe(1)
  })

  it('are asked again when its row changes, or on request', async () => {
    await open()
    await select(2)
    items[1] = item(2, { updated_at: '2026-01-02T00:00:00+00:00' })
    await tick(5_000)
    expect(detailCalls()).toBe(2)
    fireEvent.click(screen.getByRole('button', { name: 'Refresh jobs list' }))
    await tick()
    expect(detailCalls()).toBe(3)
  })

  it('follow a job that is still moving', async () => {
    details['job-2'] = { status: 'downloading' }
    await open()
    await select(2)
    await tick(10_000)
    expect(detailCalls()).toBe(3)
  })

  it('are asked at the slow pace for a job that is off the page', async () => {
    active = false
    await open()
    await select(3)
    items = [item(1)]
    await tick(30_000) // the row has gone: a change
    expect(detailCalls()).toBe(2)
    await tick(30_000)
    expect(detailCalls()).toBe(3)
  })
})

describe('shared references', () => {
  it('keeps what did not change, matching rows by id', () => {
    const before = { total: 2, items: [item(1), item(2)] }
    expect(keepUnchanged(before, structuredClone(before))).toBe(before)
    const after = keepUnchanged(before, { total: 3, items: [item(0), item(1), item(2)] })
    expect(after.items[1]).toBe(before.items[0])
    expect(after.items[2]).toBe(before.items[1])
  })
})
