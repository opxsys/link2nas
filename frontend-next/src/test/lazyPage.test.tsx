// Pages loaded on demand, and what happens when their file is gone.
import { act, cleanup, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { PageUnavailableError, RELOAD_QUIET_MS, loadPage } from '@/lib/chunkRecovery'
import { lazyPage } from '@/lib/lazyPage'

const page = (entry: string) => `<html><head><script type="module" src="${entry}"></script></head></html>`
let served: () => Promise<Response>
const gone = () => Promise.reject(new TypeError('Failed to fetch dynamically imported module'))

beforeEach(() => {
  sessionStorage.clear()
  document.head.innerHTML = '<script type="module" src="/assets/index-old.js"></script>'
  served = async () => new Response(page('/assets/index-new.js'))
  vi.stubGlobal('fetch', vi.fn(() => served()))
})
afterEach(() => { cleanup(); vi.useRealTimers(); vi.unstubAllGlobals(); document.head.innerHTML = '' })

/** Resolves to what loadPage did: reloaded, or gave up. */
async function outcome(): Promise<'reloaded' | 'gave up'> {
  return new Promise((done) => {
    loadPage(gone, () => done('reloaded')).catch((e) => {
      expect(e).toBeInstanceOf(PageUnavailableError)
      done('gave up')
    })
  })
}

describe('a page file that cannot be loaded', () => {
  it('reloads once after an update, not again right away', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    expect(await outcome()).toBe('reloaded')
    expect(await outcome()).toBe('gave up')
    vi.setSystemTime(Date.now() + RELOAD_QUIET_MS + 1)
    expect(await outcome()).toBe('reloaded')
  })

  it('never reloads when the server has the same build, or cannot be reached', async () => {
    served = async () => new Response(page('/assets/index-old.js'))
    expect(await outcome()).toBe('gave up')
    served = () => Promise.reject(new TypeError('offline'))
    expect(await outcome()).toBe('gave up')
    served = async () => new Response('bad gateway', { status: 502 })
    expect(await outcome()).toBe('gave up')
  })

  it('offers to reload instead of leaving a blank screen', async () => {
    served = async () => new Response(page('/assets/index-old.js'))
    const Page = lazyPage(gone)
    render(<Page />)
    await act(() => new Promise((r) => setTimeout(r, 20)))
    expect(screen.getByRole('alert').textContent).toContain('could not be loaded')
    expect(screen.getByRole('button', { name: 'Reload' })).toBeTruthy()
  })

  it('shows the page when it loads', async () => {
    const Page = lazyPage(async () => ({ default: () => <p>settings</p> }))
    render(<Page />)
    expect(await screen.findByText('settings')).toBeTruthy()
  })
})
