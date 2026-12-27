// The paginated jobs page: what it asks the server for, and what it keeps.
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter, useLocation, useNavigate } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Jobs from '@/pages/Jobs'
import { invalidateMe } from '@/lib/useMe'
import { publishMagnetJob } from '@/lib/magnetChannel'
import { ApiError } from '@/api/client'
import { deleteJob, getJob, listJobPage } from '@/api/jobs'
import { getMe } from '@/api/me'
import type { JobListItem, JobPage, RealJob } from '@/api/jobs'

vi.mock('@/api/me', () => ({ getMe: vi.fn() }))
vi.mock('@/api/provider-configs', () => ({ listProviderConfigs: vi.fn(async () => [{ is_enabled: true }]) }))
vi.mock('@/api/jobs', () => ({ listJobPage: vi.fn(), getJob: vi.fn(), deleteJob: vi.fn() }))
vi.mock('@/pages/Jobs/JobDetailsSheet', () => ({
  default: ({ job, onDeleteRequest }: { job: RealJob; onDeleteRequest: (id: string) => void }) => (
    <aside>
      <p>details of {job.id}</p>
      <button onClick={() => onDeleteRequest(job.id)}>ask delete</button>
    </aside>
  ),
}))
vi.mock('@/pages/Jobs/JobDeleteModal', () => ({
  default: ({ onConfirm }: { onConfirm: () => void }) => <button onClick={onConfirm}>confirm delete</button>,
}))

const item = (n: number): JobListItem => ({
  id: `job-${n}`, name: `Release ${n}`, source_type: 'magnet', status: 'completed',
  provider_name: 'realdebrid', provider_profile_name: 'main', destination_name: null,
  destination_profile_name: null, destination_status: null, destination_progress: 0, files_count: 1,
  filesize: 100, progress: 100, created_at: '2026-01-01T00:00:00+00:00', updated_at: '2026-01-01T00:00:00+00:00',
})

/** A server holding `total` jobs. */
let total = 120
let removed = new Set<string>()
let active = false
let requests: URLSearchParams[] = []

function answer(query: string): JobPage {
  const params = new URLSearchParams(query)
  const page = Number(params.get('page'))
  const perPage = Number(params.get('per_page'))
  const all = Array.from({ length: total }, (_, i) => item(i + 1)).filter((job) => !removed.has(job.id))
  return {
    items: all.slice((page - 1) * perPage, page * perPage), total, page, per_page: perPage,
    pages: Math.ceil(total / perPage), sort: 'created_at', order: 'desc', active,
    facets: {
      statuses: [{ value: 'completed', count: total }],
      providers: [{ value: 'main', count: total }],
      destinations: [{ value: 'links-only', count: total }],
    },
  }
}

let location = ''
let goBack: () => void
function Spy() {
  const current = useLocation()
  const navigate = useNavigate()
  location = current.search
  goBack = () => navigate(-1)
  return null
}

const tick = (ms = 0) => act(() => vi.advanceTimersByTimeAsync(ms))
const last = () => requests[requests.length - 1]
const click = async (name: string) => { fireEvent.click(screen.getByRole('button', { name })); await tick() }
const open = async (url = '/jobs') => {
  const view = render(<MemoryRouter initialEntries={[url]}><Jobs /><Spy /></MemoryRouter>)
  await tick()
  return view
}
const row = (n: number) => screen.getByText(`Release ${n}`).closest('tr')!
const type = (text: string) => fireEvent.change(screen.getByRole('searchbox'), { target: { value: text } })

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: false })
  localStorage.clear()
  invalidateMe()
  total = 120
  removed = new Set()
  active = false
  requests = []
  vi.mocked(getMe).mockResolvedValue({ id: 'alice', preferred_language: 'en' } as never)
  vi.mocked(listJobPage).mockReset().mockImplementation(async (query) => {
    requests.push(new URLSearchParams(query))
    return answer(query)
  })
  vi.mocked(getJob).mockReset().mockImplementation(async (id) => ({ id }) as RealJob)
  vi.mocked(deleteJob).mockReset().mockImplementation(async () => { total -= 1; return null })
})
afterEach(() => { cleanup(); vi.useRealTimers() })

describe('paging', () => {
  it('asks for 50 jobs and shows the range and total', async () => {
    await open()
    expect(requests).toHaveLength(1)
    expect(Object.fromEntries(last())).toEqual({ page: '1', per_page: '50' })
    expect(screen.getByText('1–50 of 120 jobs')).toBeTruthy()
    expect(screen.getByText('Page 1 of 3')).toBeTruthy()
    expect((screen.getByRole('button', { name: 'Previous page' }) as HTMLButtonElement).disabled).toBe(true)
    expect(getJob).not.toHaveBeenCalled()
  })

  it('moves between pages and keeps the page in the URL', async () => {
    await open()
    await click('Next page')
    expect(location).toBe('?page=2')
    expect(screen.getByText('51–100 of 120 jobs')).toBeTruthy()
    await click('Last page')
    expect(screen.getByText('101–120 of 120 jobs')).toBeTruthy()
    await act(async () => goBack())
    await tick()
    expect(screen.getByText('51–100 of 120 jobs')).toBeTruthy()
    await click('First page')
    expect(location).toBe('')
  })

  it('remembers the page size per user', async () => {
    const view = await open('/jobs?page=2')
    fireEvent.change(screen.getByLabelText('Per page'), { target: { value: '100' } })
    await tick()
    expect(location).toBe('?per_page=100')
    expect(localStorage.getItem('link2nas_jobs_per_page:alice')).toBe('100')
    view.unmount()
    requests = []
    await open()
    expect(requests.map((r) => r.get('per_page'))).toEqual(['100'])
  })

  it('reads everything from the URL and ignores nonsense', async () => {
    await open('/jobs?q=rel&status=failed&sort=size&order=asc&page=2&per_page=25')
    expect(Object.fromEntries(last())).toEqual(
      { q: 'rel', status: 'failed', sort: 'size', order: 'asc', page: '2', per_page: '25' })
    cleanup()
    await open('/jobs?sort=user_id&order=up&page=-3&per_page=7')
    expect(Object.fromEntries(last())).toEqual({ page: '1', per_page: '50' })
  })
})

describe('search, filters and sort', () => {
  it('searches 300 ms after the last keystroke, from page 1', async () => {
    await open('/jobs?page=2')
    type('rel')
    await tick(200)
    type('release')
    await tick(299)
    expect(requests).toHaveLength(1)
    await tick(1)
    expect(requests).toHaveLength(2)
    expect(Object.fromEntries(last())).toEqual({ q: 'release', page: '1', per_page: '50' })
  })

  it('combines filters, returns to page 1 and shows the server counts', async () => {
    await open('/jobs?page=2')
    fireEvent.change(screen.getByLabelText('Filter by provider'), { target: { value: 'main' } })
    await tick()
    fireEvent.change(screen.getByLabelText('Filter by destination'), { target: { value: 'links-only' } })
    await tick()
    expect(Object.fromEntries(last())).toEqual(
      { provider: 'main', destination: 'links-only', page: '1', per_page: '50' })
    expect(screen.getByRole('option', { name: 'main (120)' })).toBeTruthy()
  })

  it('sorts by a column and marks it', async () => {
    await open()
    const header = screen.getByRole('button', { name: 'Name' })
    fireEvent.click(header)
    await tick()
    expect([last().get('sort'), last().get('order')]).toEqual(['name', 'asc'])
    expect(header.closest('th')!.getAttribute('aria-sort')).toBe('ascending')
    fireEvent.click(header)
    await tick()
    expect([last().get('sort'), last().get('order')]).toEqual(['name', null])
    expect(header.closest('th')!.getAttribute('aria-sort')).toBe('descending')
  })

  it('never shows the answer to an older search', async () => {
    await open()
    const late: Array<() => void> = []
    vi.mocked(listJobPage).mockImplementation((query) => new Promise((resolve) => {
      const q = new URLSearchParams(query).get('q')
      late.push(() => resolve({ ...answer(query), items: [{ ...item(1), name: `result for ${q}` }] }))
    }))
    type('old')
    await tick(300)
    type('new')
    await tick(300)
    expect(screen.getByText('Release 1')).toBeTruthy() // previous rows stay meanwhile
    await act(async () => { late[1](); late[0]() })
    expect(screen.getByText('result for new')).toBeTruthy()
    expect(screen.queryByText('result for old')).toBeNull()
  })

  it('shows an error instead of the rows of another query', async () => {
    await open()
    vi.mocked(listJobPage).mockRejectedValue(new ApiError('server says no', 500))
    fireEvent.change(screen.getByLabelText('Filter by provider'), { target: { value: 'main' } })
    await tick()
    // A sentence in the user's language, then the server's own words.
    expect(screen.getByText(/^.+ \(server says no\)$/)).toBeTruthy()
    expect(screen.queryByText('Release 1')).toBeNull()
  })
})

describe('selection', () => {
  it('loads details by id and keeps them across pages', async () => {
    await open()
    fireEvent.click(row(3))
    await tick()
    expect(getJob).toHaveBeenCalledWith('job-3', expect.anything())
    await click('Next page')
    expect(screen.getByText('details of job-3')).toBeTruthy()
  })

  it('closes the panel of a job deleted elsewhere', async () => {
    await open()
    fireEvent.click(row(3))
    await tick()
    removed.add('job-3')
    vi.mocked(getJob).mockRejectedValue(new ApiError('Not found', 404))
    await tick(30_000)
    expect(screen.queryByText('details of job-3')).toBeNull()
  })

  it('goes back a page after deleting the last job of the last one', async () => {
    total = 101
    await open('/jobs?page=3')
    fireEvent.click(row(101))
    await tick()
    await click('ask delete')
    await click('confirm delete')
    await tick()
    expect(location).toBe('?page=2')
    expect(screen.getByText('51–100 of 100 jobs')).toBeTruthy()
    expect(screen.queryByText('details of job-101')).toBeNull()
  })

  it('selects a magnet job from another tab without touching page or filters', async () => {
    vi.useRealTimers()
    render(<MemoryRouter initialEntries={['/jobs?status=failed&page=2']}><Jobs /><Spy /></MemoryRouter>)
    await screen.findByText('Release 51')
    publishMagnetJob('alice', 'job-off-page')
    await screen.findByText('details of job-off-page')
    expect(location).toBe('?status=failed&page=2')
  })
})

describe('keyboard', () => {
  const name = (n: number) => screen.getByRole('button', { name: `Release ${n}` })
  /** What a browser does for Enter or Space on a focused button. */
  const press = async (element: HTMLElement) => {
    element.focus()
    fireEvent.click(element, { detail: 0 })
    await tick()
  }
  const panel = () => screen.getByText('details of job-3').closest('[tabindex="-1"]') as HTMLElement

  it('opens the details from the row button and moves to the panel', async () => {
    await open()
    await press(name(3))
    expect(getJob).toHaveBeenCalledWith('job-3', expect.anything())
    expect(document.activeElement).toBe(panel())
    expect(name(3).getAttribute('aria-expanded')).toBe('true')
  })

  it('closes with Escape and returns to the row', async () => {
    await open()
    await press(name(3))
    fireEvent.keyDown(panel(), { key: 'Escape' })
    await tick()
    expect(screen.queryByText('details of job-3')).toBeNull()
    expect(document.activeElement).toBe(name(3))
  })

  it('leaves the focus where it is for a mouse click', async () => {
    await open()
    fireEvent.click(row(3), { detail: 1 })
    await tick()
    expect(document.activeElement).toBe(document.body)
  })
})

describe('magnet and typing', () => {
  it('does not replace the panel while the user types a search', async () => {
    vi.useRealTimers()
    render(<MemoryRouter initialEntries={['/jobs']}><Jobs /></MemoryRouter>)
    await screen.findByText('Release 1')
    const box = screen.getByRole('searchbox') as HTMLInputElement
    box.focus()
    type('half typ')
    publishMagnetJob('alice', 'job-off-page')
    await new Promise((resolve) => setTimeout(resolve, 450))
    expect(screen.queryByText('details of job-off-page')).toBeNull()
    expect(box.value).toBe('half typ')
    expect(document.activeElement).toBe(box)
  })
})

describe('empty states', () => {
  it('tells an empty account from a filter without match', async () => {
    total = 0
    await open()
    expect(screen.getByText('No jobs yet')).toBeTruthy()
    expect(screen.queryByRole('navigation')).toBeNull()
    cleanup()
    await open('/jobs?q=zzz')
    const empty = screen.getByRole('button', { name: /clear filters/i })
    fireEvent.click(empty)
    await tick()
    expect(location).toBe('')
    expect((screen.getByRole('searchbox') as HTMLInputElement).value).toBe('')
    expect(within(document.body).queryByText('zzz')).toBeNull()
  })
})
