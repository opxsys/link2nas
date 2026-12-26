// What is said about each link or file after sending: a job that exists is never
// reported as not created (F31), and every known server message has a cause and
// an action (F3, F4).
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createBulkJobs, createTorrentJob } from '@/api/jobs'
import { ApiError } from '@/api/client'
import { allAccepted, submitLinks, submitTorrents } from '@/lib/submission'
import { explainError } from '@/lib/jobErrors'
import { en } from '@/i18n/en'
import { fr } from '@/i18n/fr'

vi.mock('@/api/jobs', () => ({ createBulkJobs: vi.fn(), createTorrentJob: vi.fn() }))
const bulk = vi.mocked(createBulkJobs)
const upload = vi.mocked(createTorrentJob)

const job = (over: object = {}) => ({
  id: 'job-1', filename: null, source_type: 'magnet', source_value: 'magnet:?xt=urn:btih:abc&dn=Some.Release',
  status: 'running', started_at: '2026-01-01T00:00:00Z', error_message: null, ...over,
})
const answer = (entry: object) => bulk.mockResolvedValue({ jobs: [{ reused: false, error: null, ...entry }] } as never)
const target = { providerId: 'p1' }

beforeEach(() => { bulk.mockReset(); upload.mockReset() })

describe('what became of a link', () => {
  it('sends to the chosen profiles, and to none for links only', async () => {
    answer({ job: job() })
    await submitLinks('x', { providerId: 'p1', destinationId: 'd1' })
    await submitLinks('x', target)
    expect(bulk.mock.calls[0][0]).toEqual(
      { source_value: 'x', provider_config_id: 'p1', destination_config_id: 'd1', auto_start: true, send_to_destination: true })
    expect(bulk.mock.calls[1][0]).toMatchObject({ destination_config_id: undefined, send_to_destination: false })
  })

  it.each([
    ['created', { job: job() }],
    ['notStarted', { job: job({ status: 'failed', started_at: null }), error: 'Provider error. Please retry.' }],
    ['notSent', { job: job({ status: 'ready' }), error: 'Local space is not allowed for this account.' }],
    ['failed', { job: job({ status: 'failed', error_message: 'boom' }) }],
    ['reused', { job: job({ status: 'completed' }), reused: true }],
    ['reusedInactive', { job: job({ status: 'failed' }), reused: true }],
    ['refused', { job: null, error: 'source_value is required' }],
  ])('%s', async (state, entry) => {
    answer(entry)
    const [item] = await submitLinks('x', target)
    expect(item.state).toBe(state)
    expect(item.jobId).toBe(state === 'refused' ? undefined : 'job-1')
  })

  it('names a magnet after what it says', async () => {
    answer({ job: job() })
    expect((await submitLinks('x', target))[0].name).toBe('Some.Release')
  })

  it('never shows a raw magnet link', async () => {
    answer({ job: job({ source_value: 'magnet:?xt=urn:btih:abc' }) })
    expect((await submitLinks('x', target))[0].name).toBe('job-1')
  })

  it.each([
    [new ApiError('No default provider config found', 400), 'refused'],
    [new ApiError('Destination permissions could not be checked. Please retry later.', 503), 'refused'],
    [new ApiError('bad gateway', 502), 'unknown'],
    [new TypeError('Failed to fetch'), 'unknown'],
  ])('a failed request %s is %s', async (error, state) => {
    bulk.mockRejectedValue(error)
    const items = await submitLinks('x', target)
    expect(items).toMatchObject([{ state, name: null }])
    expect(allAccepted(items)).toBe(false)
  })

  it('goes on with the next file when one is refused', async () => {
    upload
      .mockRejectedValueOnce(new ApiError('invalid provider_name', 400))
      .mockResolvedValueOnce({ job: job({ started_at: null, status: 'failed' }), reused: false, error: 'Provider error.' } as never)
    const files = ['a.torrent', 'b.torrent'].map((name) => new File(['x'], name))
    const items = await submitTorrents(files, target)
    expect(items.map((item) => [item.name, item.state])).toEqual([['a.torrent', 'refused'], ['b.torrent', 'notStarted']])
    expect(items.map((item) => allAccepted([item]))).toEqual([false, true])
  })
})

/** The messages of the job routes, as the server writes them. */
const MESSAGES: [string, string][] = [
  ['Provider authentication failed. Please check the API key.', 'errKeyRefused'],
  ['Provider rejected this link or torrent. Please check that it is valid and supported.', 'errRejected'],
  ['Provider temporarily unavailable. Please retry later.', 'errProviderBusy'],
  ['Provider error. Please retry or check the provider configuration.', 'errProviderSaid'],
  ['Provider returned no download URL', 'errNoUrl'],
  ['No default provider config found', 'errNoProvider'],
  ['Provider config not found', 'errNoProvider'],
  ['Provider config is disabled', 'errNoProvider'],
  ['Provider API key is missing', 'errNoProvider'],
  ['No default destination config found', 'errDestSetup'],
  ['Destination config not found', 'errDestSetup'],
  ['Destination config is disabled', 'errDestSetup'],
  ['Invalid NAS config', 'errDestSetup'],
  ['Local space is not allowed for this account.', 'errLocalSpace'],
  ['This account is disabled.', 'errAccount'],
  ['This account has expired.', 'errAccount'],
  ['Destination permissions could not be checked. Please retry later.', 'errPermissions'],
  ['Destination authentication failed. Please check the destination credentials.', 'errDestKey'],
  ['Destination connection error. Please check the URL and network access.', 'errDestReach'],
  ['Destination SSL certificate error. Please check the SSL configuration.', 'errDestReach'],
  ['Destination folder does not exist or is not accessible. Please check the destination folder.', 'errDestFolder'],
  ['Destination write access failed. Please check folder permissions and destination path.', 'errDestFolder'],
  ['Destination temporarily unavailable. Please retry later.', 'errDestBusy'],
  ['Destination error. Please check the destination configuration.', 'errDestSetup'],
  ['Torrent file content is no longer available', 'errTorrentFile'],
  ['Fichier .torrent manquant.', 'errTorrentFile'],
  ['Nom de fichier vide.', 'errTorrentFile'],
  ['source_value is required', 'errEmpty'],
]

describe('known server messages', () => {
  it.each(MESSAGES)('%s', (message, title) => {
    const help = explainError(message)!
    expect(help.title).toBe(title)
    for (const texts of [fr, en]) {
      expect(texts[help.title]).toBeTruthy()
      expect(texts[help.advice]).toBeTruthy()
    }
  })

  it('claims nothing about an unknown one', () => {
    expect(explainError('disk full')).toBeNull()
    expect(explainError(null)).toBeNull()
  })

  it('has the same keys in French and English', () => {
    expect(Object.keys(fr).sort()).toEqual(Object.keys(en).sort())
  })
})
