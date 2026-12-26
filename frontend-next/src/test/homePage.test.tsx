// The redesigned home and creation pages: the drop field, the first run, the
// counts, the server disk and the result of a submission.
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Dashboard from '@/pages/Dashboard'
import NewJob from '@/pages/NewJob'
import { countLink } from '@/pages/Dashboard/DashboardMetrics'
import { invalidateMe } from '@/lib/useMe'
import { createBulkJobs, createTorrentJob, listJobPage } from '@/api/jobs'
import { listProviderConfigs } from '@/api/provider-configs'
import { listDestinationConfigs } from '@/api/destination-configs'
import { getMaintenanceStatus } from '@/api/admin-maintenance'
import { ApiError } from '@/api/client'

vi.mock('@/api/me', () => ({ getMe: vi.fn(async () => ({ id: 'alice', preferred_language: 'en' })) }))
vi.mock('@/api/system', () => ({ getControlCenter: vi.fn(async () => ({ status_counts: { queued: 2 } })) }))
vi.mock('@/api/admin-maintenance', () => ({ getMaintenanceStatus: vi.fn() }))
vi.mock('@/api/provider-configs', () => ({ listProviderConfigs: vi.fn() }))
vi.mock('@/api/destination-configs', () => ({ listDestinationConfigs: vi.fn() }))
vi.mock('@/api/jobs', () => ({
  listJobPage: vi.fn(), getJobDayCounts: vi.fn(async () => ({ completed: 1, failed: 0 })),
  createBulkJobs: vi.fn(), createTorrentJob: vi.fn(),
}))

const provider = { id: 'p1', name: 'My debrid', is_enabled: true, is_default: true }
const nas = { id: 'd1', name: 'My NAS', is_enabled: true, is_default: false }
const bulk = vi.mocked(createBulkJobs)

function setup({ providers = [provider], destinations = [] as object[], jobs = [] as object[] } = {}) {
  vi.mocked(listProviderConfigs).mockResolvedValue(providers as never)
  vi.mocked(listDestinationConfigs).mockResolvedValue(destinations as never)
  vi.mocked(listJobPage).mockResolvedValue({ items: jobs, active: false } as never)
}

function Where() {
  const location = useLocation()
  return <p>at {location.pathname}{location.search} {JSON.stringify(location.state)}</p>
}
const open = (element = <Dashboard />, state?: object) => render(
  <MemoryRouter initialEntries={[{ pathname: '/', state }]}>
    <Routes><Route path="/" element={element} /><Route path="*" element={<Where />} /></Routes>
  </MemoryRouter>,
)
const field = () => screen.findByRole('textbox', { name: 'Paste one or more magnet links or URLs' })
const send = () => screen.getByRole('button', { name: 'Send' }) as HTMLButtonElement
/** Types, then waits for the profiles: until then nothing can be sent. */
async function type(value: string) {
  fireEvent.change(await field(), { target: { value } })
  await vi.waitFor(() => expect(send().disabled).toBe(false))
}

beforeEach(() => {
  localStorage.clear()
  invalidateMe()
  bulk.mockReset()
  vi.mocked(getMaintenanceStatus).mockReset().mockRejectedValue(new ApiError('no', 403))
})
afterEach(cleanup)

describe('first run', () => {
  it('shows the steps left instead of the field and four zeros', async () => {
    setup({ providers: [], destinations: [] })
    open()
    await screen.findByRole('heading', { name: 'Before your first job' })
    expect(screen.queryByRole('textbox')).toBeNull()
    expect(screen.queryByText('Active Jobs')).toBeNull()
    expect(screen.getByRole('link', { name: /Set up : Add or enable a provider/ }).getAttribute('href'))
      .toBe('/settings?section=providers')
    expect(screen.getByRole('link', { name: /Set up : Choose a destination/ })).toBeTruthy()
  })

  it('drops a step once done, and keeps the jobs made before', async () => {
    setup({ providers: [{ ...provider, is_enabled: false }], destinations: [nas], jobs: [job('1')] })
    open()
    await screen.findByText('Old.Release')
    expect(screen.queryByRole('link', { name: /Choose a destination/ })).toBeNull()
    expect(screen.getByRole('link', { name: /Add or enable a provider/ })).toBeTruthy()
  })
})

const job = (id: string) => ({
  id, name: 'Old.Release', status: 'completed', provider_name: 'realdebrid', provider_profile_name: 'My debrid',
  destination_name: 'synology', destination_profile_name: 'My NAS', destination_status: null,
  destination_progress: 0, progress: 100, filesize: 10, created_at: '2026-01-01T00:00:00Z',
})

describe('drop field', () => {
  it('says where the links go, sends them, and reports a job created but not started', async () => {
    setup({ destinations: [nas] })
    bulk.mockResolvedValue({ jobs: [{
      job: { id: 'job-9', filename: 'New.Release', source_value: 'x', status: 'failed', started_at: null },
      reused: false, error: 'Provider authentication failed. Please check the API key.',
    }] } as never)
    open()
    await type('magnet:?xt=urn:btih:abc')
    // A destination that is not the default is never picked on its own, nor called the default.
    expect(screen.getByText('download links')).toBeTruthy()
    expect(screen.queryByText('My NAS')).toBeNull()
    fireEvent.click(send())

    await screen.findByText('Created, but not started')
    expect(screen.queryByText('Not created')).toBeNull()
    expect(screen.getByText('1 created, 1 not started')).toBeTruthy()
    expect(screen.getByText('The provider refuses the access key.')).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Open settings' }).getAttribute('href')).toBe('/settings?section=providers')
    expect((await field() as HTMLTextAreaElement).value).toBe('')
    fireEvent.click(screen.getByRole('link', { name: 'View job' }))
    expect(await screen.findByText('at /jobs {"selectedJobId":"job-9"}')).toBeTruthy()
  })

  it('keeps what was typed when nothing was created', async () => {
    setup()
    bulk.mockRejectedValue(new ApiError('No default provider config found', 400))
    open()
    await type('https://example.com/a.iso')
    fireEvent.click(send())
    await screen.findByText('Not created')
    expect((await field() as HTMLTextAreaElement).value).toBe('https://example.com/a.iso')
  })

  it('picks a destination when links only is unticked', async () => {
    setup({ destinations: [nas] })
    bulk.mockResolvedValue({ jobs: [] } as never)
    open()
    await type('x')
    fireEvent.click(screen.getByRole('button', { name: 'Change' }))
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.click(send())
    await vi.waitFor(() => expect(bulk).toHaveBeenCalled())
    expect(bulk.mock.calls[0][0]).toMatchObject({ destination_config_id: 'd1', send_to_destination: true })
  })

  it('opens the .torrent tab of the creation page', async () => {
    setup()
    open(<NewJob />, { tab: 'torrent' })
    expect((await screen.findByRole('tab', { name: 'Torrent Files' })).getAttribute('aria-selected')).toBe('true')
    expect(createTorrentJob).not.toHaveBeenCalled()
  })
})

describe('counts and storage', () => {
  it('leads to the matching jobs', async () => {
    setup()
    open()
    const waiting = (await screen.findByText('Waiting')).closest('a')!
    await vi.waitFor(() => expect(within(waiting).getByText('2')).toBeTruthy())
    expect(waiting.getAttribute('href')).toBe('/jobs?status=queued&sort=updated_at')
    expect(screen.getByText('Failed Today').closest('a')!.getAttribute('href')).toBe('/jobs?status=failed&sort=updated_at')
  })

  it('filters on a status only when it alone makes the count', () => {
    expect(countLink(['queued', 'waiting'], { queued: 1, waiting: 2 })).toBe('/jobs?sort=updated_at')
    expect(countLink(['queued', 'waiting'], {})).toBe('/jobs?sort=updated_at')
    expect(countLink(['queued', 'waiting'], { waiting: 2, completed: 4 })).toBe('/jobs?status=waiting&sort=updated_at')
  })

  it('fills the bar with the space in use, on the server', async () => {
    setup()
    vi.mocked(getMaintenanceStatus).mockResolvedValue({ disk: {
      ok: true, path: '/data', total_bytes: 4e12, used_bytes: 3.8e12, free_bytes: 2e11,
      percent_used: 95, percent_free: 5, message: '',
    } } as never)
    open()
    const bar = await screen.findByRole('progressbar', { name: 'Link2NAS server storage' })
    expect(bar.getAttribute('aria-valuenow')).toBe('95')
    expect((bar.firstChild as HTMLElement).style.width).toBe('95%')
    expect(screen.getByText('Almost full.')).toBeTruthy()
    expect(screen.getByText('3.5 TB')).toBeTruthy()
  })

  it('hides the disk from those who may not see it', async () => {
    setup()
    open()
    await field()
    expect(screen.queryByText('Link2NAS server storage')).toBeNull()
  })
})
