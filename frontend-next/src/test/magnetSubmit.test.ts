import { beforeEach, describe, expect, it, vi } from 'vitest'
import { getPendingMagnet, type PendingMagnet } from '@/lib/magnet'
import { submitPendingMagnet } from '@/lib/magnetSubmit'
import { createBulkJobs } from '@/api/jobs'
import { ApiError } from '@/api/client'
import { MAGNET } from './magnet.helpers'

vi.mock('@/api/jobs', () => ({ createBulkJobs: vi.fn() }))
const create = vi.mocked(createBulkJobs)

const pending: PendingMagnet = {
  magnet: MAGNET, trusted: true, expectedUserId: 'alice',
  capturedAt: Date.now(), submitted: false, presented: true,
}
const answer = (extra: object = {}) =>
  ({ jobs: [{ job: { id: 'job-1' }, reused: false, error: null, ...extra }] }) as never

function useLocks(available: boolean) {
  const request = vi.fn(async (_name: string, task: () => Promise<unknown>) => task())
  Object.defineProperty(navigator, 'locks', { value: available ? { request } : undefined, configurable: true })
  return request
}

beforeEach(() => {
  localStorage.clear()
  sessionStorage.clear()
  create.mockReset()
  useLocks(true)
})

describe.each([true, false])('submitPendingMagnet (Web Locks: %s)', (locks) => {
  beforeEach(() => { useLocks(locks) })

  it('sends one request for concurrent callers', async () => {
    create.mockResolvedValue(answer())
    const results = await Promise.all([submitPendingMagnet(pending), submitPendingMagnet(pending)])
    expect(create).toHaveBeenCalledTimes(1)
    expect(create).toHaveBeenCalledWith({ source_value: MAGNET, auto_start: true, send_to_destination: true })
    expect(results[0]).toEqual({ kind: 'created', jobId: 'job-1' })
    expect(getPendingMagnet()).toBeNull()
  })

  it.each([new TypeError('network'), new ApiError('boom', 502)])(
    'never resends after an ambiguous failure (%s)', async (error) => {
      create.mockRejectedValue(error)
      expect(await submitPendingMagnet(pending)).toEqual({ kind: 'unknown' })
      expect(getPendingMagnet()?.submitted).toBe(true)
      expect(await submitPendingMagnet(getPendingMagnet()!)).toEqual({ kind: 'unknown' })
      expect(create).toHaveBeenCalledTimes(1)
    })
})

describe('outcomes', () => {
  it('reports reused and failed jobs', async () => {
    create.mockResolvedValueOnce(answer({ reused: true }))
    expect((await submitPendingMagnet(pending)).kind).toBe('reused')
    create.mockResolvedValueOnce(answer({ error: 'nope' }))
    expect((await submitPendingMagnet(pending)).kind).toBe('job-failed')
  })

  it('drops a refused link', async () => {
    create.mockRejectedValue(new ApiError('No default provider config found', 400))
    expect(await submitPendingMagnet(pending))
      .toEqual({ kind: 'rejected', message: 'No default provider config found' })
    expect(getPendingMagnet()).toBeNull()
  })

  it('keeps the link when the session expired', async () => {
    create.mockRejectedValue(new ApiError('Invalid API key', 401))
    expect(await submitPendingMagnet(pending)).toEqual({ kind: 'auth' })
    expect(getPendingMagnet()).toMatchObject({ submitted: false, presented: false })
  })

  it('does not write the link to localStorage without Web Locks', async () => {
    useLocks(false)
    const spy = vi.spyOn(Storage.prototype, 'setItem')
    create.mockResolvedValue(answer())
    await submitPendingMagnet(pending)
    const persisted = spy.mock.calls.filter(([key]) => String(key).includes('claim'))
    expect(JSON.stringify(persisted)).not.toContain('btih')
    spy.mockRestore()
  })

  it('gives up when another tab holds the claim', async () => {
    useLocks(false)
    const original = Storage.prototype.setItem
    const spy = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(function (this: Storage, key, value) {
      original.call(this, key, key.includes('claim') ? `${Date.now()}:other-tab` : value)
    })
    expect(await submitPendingMagnet(pending)).toEqual({ kind: 'unknown' })
    expect(create).not.toHaveBeenCalled()
    spy.mockRestore()
  })
})
