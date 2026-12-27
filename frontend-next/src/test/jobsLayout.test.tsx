// The redesigned Jobs page: where a job stands, where its detail shows, and
// what the detail says. Widths themselves are measured in real browsers
// (docs/ux-audit/tools/jobs.mjs).
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import Jobs from '@/pages/Jobs'
import JobDetailsSheet from '@/pages/Jobs/JobDetailsSheet'
import { jobCycle } from '@/pages/Jobs/jobCycle'
import { formatDateTime } from '@/lib/formatDate'
import { invalidateMe } from '@/lib/useMe'
import { getJob, listJobPage } from '@/api/jobs'
import { getMe } from '@/api/me'
import type { CycleSource } from '@/pages/Jobs/jobCycle'
import type { JobListItem, JobPage, RealJob } from '@/api/jobs'

vi.mock('@/api/me', () => ({ getMe: vi.fn(async () => ({ id: 'alice', preferred_language: 'en' })) }))
vi.mock('@/api/provider-configs', () => ({ listProviderConfigs: vi.fn(async () => [{ is_enabled: true }]) }))
vi.mock('@/api/jobs', () => ({ listJobPage: vi.fn(), getJob: vi.fn(), deleteJob: vi.fn() }))

beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function () { this.setAttribute('open', '') }
  HTMLDialogElement.prototype.close = function () { this.removeAttribute('open') }
})

const source = (over: Partial<CycleSource>): CycleSource => ({
  status: 'completed', progress: 100, destination_status: null, destination_progress: 0,
  destination_name: null, destination_profile_name: null, ...over,
})
const nas = { destination_name: 'synology' }

describe('jobCycle', () => {
  it.each<[string, Partial<CycleSource>, string, string, number | null]>([
    ['not started', { status: 'created' }, 'wait', 'wait', null],
    ['queued', { status: 'queued' }, 'wait', 'wait', null],
    ['downloading', { status: 'downloading', progress: 42 }, 'now', 'wait', 42],
    ['choosing files', { status: 'waiting_files_selection', progress: 0 }, 'now', 'wait', null],
    ['failed', { status: 'failed' }, 'fail', 'wait', null],
    ['cancelled', { status: 'cancelled' }, 'stop', 'wait', null],
    ['links only, ready', { status: 'ready' }, 'done', 'done', null],
    ['ready, not sent', { status: 'ready', ...nas }, 'done', 'wait', null],
    ['sending', { status: 'ready', ...nas, destination_status: 'downloading', destination_progress: 37 }, 'done', 'now', 37],
    ['sent', { ...nas, destination_status: 'sent' }, 'done', 'done', null],
    ['flagged as sent', { ...nas, sent_to_destination: true }, 'done', 'done', null],
    ['send failed', { ...nas, destination_status: 'failed' }, 'done', 'fail', null],
    ['new send after a success', { ...nas, sent_to_destination: true, destination_status: 'queued' }, 'done', 'now', null],
    ['transfer stopped', { status: 'ready', ...nas, destination_status: 'cancelled' }, 'done', 'stop', null],
  ])('%s', (_name, over, debrid, end, percent) => {
    expect(jobCycle(source(over))).toMatchObject({ debrid, end, percent })
  })

  it('tells a links-only job from one with a destination', () => {
    expect(jobCycle(source({})).linksOnly).toBe(true)
    expect(jobCycle(source({ destination_config_id: 'd1' })).linksOnly).toBe(false)
  })
})

describe('formatDateTime', () => {
  it('writes a short date and time in the language of the application', () => {
    const value = '2026-03-04T15:06:00+00:00'
    const at = new Date(value)
    const as = (locale: string) => at.toLocaleString(locale, { dateStyle: 'short', timeStyle: 'short' })
    expect(formatDateTime(value, 'fr')).toBe(as('fr'))
    // The browser speaks English here: its own variant is kept.
    expect(formatDateTime(value, 'en')).toBe(as(navigator.language))
  })

  it('returns nothing for a missing or unreadable date', () => {
    expect(formatDateTime(null, 'fr')).toBeNull()
    expect(formatDateTime('never', 'fr')).toBeNull()
  })
})

const job = (over: Partial<RealJob>) => ({
  id: 'job-1', source_type: 'torrent_file', source_value: 'torrent:abc', status: 'failed', allowed_actions: ['restart'],
  provider_profile_name: 'main', provider_config_id: 'p1', filename: 'Release', files: [], output_links: [],
  destination_name: 'synology', destination_profile_name: 'NAS', destination_status: null, destination_progress: 0,
  progress: 0, error_message: 'Traceback: provider exploded', created_at: '2026-01-01T00:00:00+00:00', ...over,
}) as unknown as RealJob

const inspect = (over: Partial<RealJob> = {}) => render(
  <JobDetailsSheet job={job(over)} actionPending={null} actionError={null} onClose={() => undefined}
    onAction={async () => undefined} onDeleteRequest={() => undefined} />)

afterEach(cleanup)

describe('inspector', () => {
  it('shows the itinerary with a word for each step', () => {
    inspect()
    const steps = within(screen.getByRole('list', { name: 'Job itinerary' })).getAllByRole('listitem')
    expect(steps.map((li) => li.textContent)).toEqual([
      'SourceTorrent filedone', 'Debridmainfailed', 'DestinationNASnot yet',
    ])
  })

  it('explains a failure and keeps the raw message folded', () => {
    inspect()
    expect(screen.getByText('The job failed.')).toBeTruthy()
    expect(screen.getByText('Check the provider in Settings, then restart the job.')).toBeTruthy()
    const raw = screen.getByText('Traceback: provider exploded')
    expect(raw.closest('details')!.open).toBe(false)
  })

  it('gives no advice the job cannot follow', () => {
    inspect({ allowed_actions: [] })
    expect(screen.getByText('The job failed.')).toBeTruthy()
    expect(screen.queryByText('Check the provider in Settings, then restart the job.')).toBeNull()
  })

  it('reports a failed transfer apart from the job', () => {
    inspect({ status: 'completed', error_message: null, destination_status: 'failed', destination_message: 'disk full' })
    expect(screen.queryByText('The job failed.')).toBeNull()
    expect(screen.getByText('The transfer to the destination failed.')).toBeTruthy()
    expect(screen.getByText('disk full')).toBeTruthy()
  })

  it('keeps the five tabs of beta.10', () => {
    inspect({})
    expect(screen.getAllByRole('tab').map((tab) => tab.textContent)).toEqual(['Summary', 'Destination', 'Files', 'Links', 'Technical'])
  })

  it('shows the progress of the step under way, on every tab', () => {
    inspect({ status: 'downloading', progress: 42, error_message: null })
    fireEvent.click(screen.getByRole('tab', { name: 'Technical' }))
    expect(screen.getByRole('progressbar', { name: 'Download progress' }).getAttribute('aria-valuenow')).toBe('42')
    expect(screen.getByRole('tabpanel').getAttribute('aria-labelledby')).toBe(screen.getByRole('tab', { name: 'Technical' }).id)
  })
})

const item: JobListItem = {
  id: 'job-1', name: 'Release', source_type: 'magnet', status: 'ready', provider_name: 'realdebrid',
  provider_profile_name: 'main', destination_name: 'synology', destination_profile_name: 'NAS',
  destination_status: 'downloading', destination_progress: 37, files_count: 1, filesize: 100, progress: 100,
  created_at: '2026-01-01T00:00:00+00:00', updated_at: '2026-01-01T00:00:00+00:00',
}
const page: JobPage = {
  items: [item], total: 1, page: 1, per_page: 50, pages: 1, sort: 'created_at', order: 'desc', active: false,
  facets: { statuses: [], providers: [], destinations: [] },
}

describe('page', () => {
  /** The width the list's zone reports; ResizeObserver is missing from jsdom. */
  let width = 1200
  beforeEach(() => {
    localStorage.clear()
    invalidateMe()
    vi.mocked(getMe).mockResolvedValue({ id: 'alice', preferred_language: 'en' } as never)
    vi.mocked(listJobPage).mockReset().mockResolvedValue(page)
    vi.mocked(getJob).mockReset().mockResolvedValue(job({}))
    vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} })
    vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockImplementation(() => width)
  })
  afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks() })

  const open = async (url = '/jobs') => {
    render(<MemoryRouter initialEntries={[url]}><Jobs /></MemoryRouter>)
    await screen.findByRole('button', { name: 'Release' })
  }
  const select = () => act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Release' })) })

  it('keeps a column for the detail when there is room', async () => {
    width = 890
    await open()
    const column = screen.getByRole('complementary', { name: 'Job details' })
    expect(within(column).getByText('Choose a job to see its details.')).toBeTruthy()
    await select()
    expect(within(column).getByRole('heading', { name: 'Release' })).toBeTruthy()
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('keeps no empty column when there is no job to choose', async () => {
    vi.mocked(listJobPage).mockResolvedValue({ ...page, items: [], total: 0 })
    render(<MemoryRouter initialEntries={['/jobs']}><Jobs /></MemoryRouter>)
    await screen.findByText('No jobs yet')
    expect(screen.queryByRole('complementary')).toBeNull()
    expect(screen.getAllByRole('link', { name: /new job/i })).toHaveLength(1)
  })

  it('opens the detail over the list when there is not', async () => {
    width = 889
    await open()
    expect(screen.queryByRole('complementary')).toBeNull()
    await select()
    const window = screen.getByRole('dialog', { name: 'Job details' })
    expect(within(window).getByRole('heading', { name: 'Release', level: 3 })).toBeTruthy()
    expect(within(window).getAllByRole('button', { name: 'Close' })).toHaveLength(1)
    await act(async () => { fireEvent.click(within(window).getByRole('button', { name: 'Close' })) })
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('shows the transfer under way in the list', async () => {
    width = 1200
    await open()
    expect(screen.getByRole('row', { name: /Release/ }).textContent).toContain('Sending 37%')
  })

  it('folds the filters behind a button, counting the ones in use', async () => {
    width = 1200
    await open('/jobs?status=ready&provider=main')
    const toggle = screen.getByRole('button', { name: 'Filters (2)' })
    expect(toggle.getAttribute('aria-expanded')).toBe('false')
    fireEvent.click(toggle)
    expect(toggle.getAttribute('aria-expanded')).toBe('true')
  })

  it('sorts by any column, shown or not', async () => {
    width = 1200
    await open()
    await act(async () => {
      fireEvent.change(screen.getByRole('combobox', { name: 'Sort by' }), { target: { value: 'size:asc' } })
    })
    const last = new URLSearchParams(vi.mocked(listJobPage).mock.calls.slice(-1)[0][0])
    expect([last.get('sort'), last.get('order')]).toEqual(['size', 'asc'])
  })
})
