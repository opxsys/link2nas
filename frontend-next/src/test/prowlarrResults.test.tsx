// Prowlarr results: everything about a result on its row, a sort that works from
// the keyboard, and what really happened when it is added.
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import ProwlarrResultList from '@/pages/Prowlarr/ProwlarrResultList'
import { formatAge } from '@/pages/Prowlarr/prowlarr.utils'
import SearchFailure from '@/pages/Prowlarr/SearchFailure'
import { explainError } from '@/lib/jobErrors'
import { createJobFromProwlarr } from '@/api/prowlarr'
import { ApiError } from '@/api/client'

vi.mock('@/api/me', () => ({ getMe: vi.fn(async () => ({ id: 'u', preferred_language: 'en' })) }))
vi.mock('@/api/prowlarr', () => ({ createJobFromProwlarr: vi.fn() }))
const create = vi.mocked(createJobFromProwlarr)

const result = (id: string, extra: object = {}) => ({
  result_id: id, title: `Some.release.${id}`, indexer: 'Free Archive', size: 2_000_000_000, seeders: 12,
  publish_date: new Date(Date.now() - 3 * 86_400_000).toISOString(), categories: [2000],
  has_real_magnet: true, has_torrent_download: false, has_info_url: true, ...extra,
})

const sorted = vi.fn()
const open = (results = [result('a')]) => render(
  <MemoryRouter>
    <ProwlarrResultList
      results={results as never} sort={{ field: 'age', dir: 'desc' }} onSort={sorted} onSortChange={sorted}
      page={1} pageSize={25} hasNext={false} onPageChange={() => {}} onPageSizeChange={() => {}}
    />
  </MemoryRouter>,
)
const add = (id = 'a') => screen.getByRole('button', { name: `Add & start : Some.release.${id}` })

beforeEach(() => { localStorage.clear(); create.mockReset(); sorted.mockReset() })
afterEach(cleanup)

describe('a result', () => {
  it('shows its size, sources, age, indexer and kind of link', () => {
    open()
    const row = screen.getAllByRole('row')[1]
    for (const text of ['1.9 GB', '12', '3 d', 'Free Archive']) expect(row.textContent).toContain(text)
    expect(row.textContent).toContain('Magnet')
    expect(row.textContent).toContain('Some.release.a')
  })

  it('cannot be added without a usable link, and says why', () => {
    open([result('a', { has_real_magnet: false })])
    expect((add() as HTMLButtonElement).disabled).toBe(true)
    expect(screen.getByText('No usable link.')).toBeTruthy()
  })

  it('sorts from a header button and from the selector', () => {
    open()
    fireEvent.click(screen.getByRole('button', { name: 'Size' }))
    expect(sorted).toHaveBeenLastCalledWith('size')
    fireEvent.change(screen.getByRole('combobox', { name: 'Sort by' }), { target: { value: 'seeders:desc' } })
    expect(sorted).toHaveBeenLastCalledWith({ field: 'seeders', dir: 'desc' })
    expect(screen.getByRole('columnheader', { name: 'Age' }).getAttribute('aria-sort')).toBe('descending')
  })

  it('writes ages in the language of the interface', () => {
    const t = (key: string) => ({ ageDays: 'j', ageHours: 'h' } as Record<string, string>)[key] ?? key
    expect(formatAge(new Date(Date.now() - 5 * 86_400_000).toISOString(), t)).toBe('5 j')
    expect(formatAge(new Date(Date.now() - 2 * 3_600_000).toISOString(), t)).toBe('2 h')
    expect(formatAge(null, t)).toBe('—')
  })
})

describe('adding a result', () => {
  it('says it is created and started, and leads to the job', async () => {
    create.mockResolvedValue({ id: 'j1', status: 'queued', source_type: 'magnet', started: true })
    open()
    fireEvent.click(add())
    expect(await screen.findByText('Created and started')).toBeTruthy()
    expect(screen.getByRole('link', { name: 'View job' }).getAttribute('href')).toBe('/jobs')
    expect(screen.queryByRole('button', { name: /Add & start/ })).toBeNull()
  })

  it('never calls a created job not created', async () => {
    create.mockResolvedValue({ id: 'j1', status: 'queued', source_type: 'magnet', started: false, start_error: 'Provider authentication failed' })
    open()
    fireEvent.click(add())
    expect(await screen.findByText('Created, but not started')).toBeTruthy()
    expect(screen.queryByText('Not created')).toBeNull()
    expect(screen.getByRole('link', { name: 'View job' })).toBeTruthy()
    // The cause in the interface's words, the server's words folded.
    expect(screen.getByText('Provider authentication failed').closest('details')).toBeTruthy()
  })

  it('lets a refusal be tried again, but not a lost answer', async () => {
    create.mockRejectedValueOnce(new ApiError('No default provider config found', 400))
    create.mockRejectedValueOnce(new TypeError('network'))
    open([result('a'), result('b')])
    fireEvent.click(add('a'))
    expect(await screen.findByText('Not created')).toBeTruthy()
    expect(add('a')).toBeTruthy()
    fireEvent.click(add('b'))
    expect(await screen.findByText('No reliable answer')).toBeTruthy()
    const second = screen.getAllByRole('row')[2]
    expect(within(second).queryByRole('button')).toBeNull()
  })
})

describe('when the indexer cannot answer', () => {
  it('says why in the interface words and folds the technical ones', () => {
    render(<MemoryRouter><SearchFailure message="Unable to connect to Prowlarr" /></MemoryRouter>)
    expect(screen.getByText('Prowlarr does not answer.')).toBeTruthy()
    expect(screen.getByText('Unable to connect to Prowlarr').closest('details')).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Open settings' }).getAttribute('href')).toBe('/settings?section=prowlarr')
  })

  it('knows a refused key and an expired result', () => {
    render(<MemoryRouter><SearchFailure message="Prowlarr returned HTTP 401" /></MemoryRouter>)
    expect(screen.getByText('Prowlarr refuses the API key.')).toBeTruthy()
    expect(explainError('Result not found or has expired. Please search again.')?.title).toBe('errResultGone')
  })
})
