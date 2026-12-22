// Messages between tabs, and what the jobs page does with them.
import { cleanup, renderHook, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { publishMagnetJob } from '@/lib/magnetChannel'
import { useMagnetSelection } from '@/pages/Jobs/useMagnetSelection'
import { getMe } from '@/api/me'

vi.mock('@/api/me', () => ({ getMe: vi.fn() }))

function jobsState(extra: object = {}) {
  return {
    refresh: vi.fn(async () => {}),
    selectJob: vi.fn(),
    selectedJobId: null as string | null,
    filters: { search: '', status: '', provider: '', destination: '' },
    ...extra,
  }
}

async function listen(state: ReturnType<typeof jobsState>) {
  renderHook(() => useMagnetSelection(state as never))
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 50))

beforeEach(() => { vi.mocked(getMe).mockResolvedValue({ id: 'alice' } as never) })
afterEach(() => {
  cleanup()
  document.body.innerHTML = ''
})

describe('magnet job broadcast', () => {
  it('refreshes and selects in an idle jobs tab', async () => {
    const state = jobsState()
    await listen(state)
    publishMagnetJob('alice', 'job-1')
    await waitFor(() => expect(state.selectJob).toHaveBeenCalledWith('job-1'))
    expect(state.refresh).toHaveBeenCalledWith({ silent: true })
  })

  it('ignores another account', async () => {
    const state = jobsState()
    await listen(state)
    publishMagnetJob('bob', 'job-1')
    await settle()
    expect(state.refresh).not.toHaveBeenCalled()
  })

  it.each([
    ['a focused field', () => { document.body.innerHTML = '<input>'; document.querySelector('input')!.focus() }],
    ['an open dialog', () => { document.body.innerHTML = '<div role="dialog"></div>' }],
    ['a pending choice', () => { document.body.innerHTML = '<div data-user-input></div>' }],
  ])('refreshes without selecting during %s', async (_label, arrange) => {
    const state = jobsState()
    await listen(state)
    arrange()
    publishMagnetJob('alice', 'job-1')
    await waitFor(() => expect(state.refresh).toHaveBeenCalled())
    await settle()
    expect(state.selectJob).not.toHaveBeenCalled()
  })

  it('does not toggle off an already selected job', async () => {
    const state = jobsState({ selectedJobId: 'job-1' })
    await listen(state)
    publishMagnetJob('alice', 'job-1')
    await waitFor(() => expect(state.refresh).toHaveBeenCalled())
    await settle()
    expect(state.selectJob).not.toHaveBeenCalled()
  })

  it('carries identifiers only', async () => {
    const received: unknown[] = []
    const channel = new BroadcastChannel('link2nas-magnet')
    channel.onmessage = (event) => received.push(event.data)
    publishMagnetJob('alice', 'job-1')
    await waitFor(() => expect(received).toEqual([{ type: 'magnet-job', userId: 'alice', jobId: 'job-1' }]))
    channel.close()
  })
})
