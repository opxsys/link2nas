// Sign-in resume and automatic submission through the real routes.
import { StrictMode } from 'react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import MagnetResumeGate from '@/components/auth/MagnetResumeGate'
import Magnet from '@/pages/Magnet'
import { captureMagnetFromLocation } from '@/lib/magnet'
import { invalidateMe } from '@/lib/useMe'
import { getMe } from '@/api/me'
import { createBulkJobs } from '@/api/jobs'
import { fragment, MAGNET } from './magnet.helpers'

vi.mock('@/api/me', () => ({ getMe: vi.fn() }))
vi.mock('@/api/jobs', () => ({ createBulkJobs: vi.fn() }))
const create = vi.mocked(createBulkJobs)

function signedInAs(id: string, extra: object = {}) {
  vi.mocked(getMe).mockResolvedValue(
    { id, email: `${id}@example.test`, preferred_language: 'en', force_password_change: false, ...extra } as never)
}

function Jobs() {
  return <p>jobs {JSON.stringify(useLocation().state)}</p>
}

function renderApp() {
  return render(
    <StrictMode>
      <MemoryRouter initialEntries={['/dashboard']}>
        <Routes>
          <Route element={<MagnetResumeGate />}>
            <Route path="dashboard" element={<p>dashboard</p>} />
            <Route path="settings" element={<p>settings</p>} />
            <Route path="magnet" element={<Magnet />} />
            <Route path="jobs" element={<Jobs />} />
          </Route>
        </Routes>
      </MemoryRouter>
    </StrictMode>,
  )
}

/** Browser already activated for "alice", then a click on a magnet link. */
function clickMagnet(key = 'k1') {
  localStorage.setItem('link2nas_magnet_key', 'k1')
  localStorage.setItem('link2nas_magnet_owners', '["alice"]')
  localStorage.setItem('link2nas_magnet_last_user', 'alice')
  window.history.replaceState(null, '', fragment(key))
  captureMagnetFromLocation()
}

beforeEach(() => {
  localStorage.clear()
  sessionStorage.clear()
  invalidateMe()
  create.mockReset()
  create.mockResolvedValue({ jobs: [{ job: { id: 'job-1' }, reused: false, error: null }] } as never)
  Object.defineProperty(navigator, 'locks', { value: undefined, configurable: true })
})
afterEach(cleanup)

describe('magnet flow', () => {
  it('creates the job once and selects it, without any confirmation', async () => {
    clickMagnet()
    signedInAs('alice')
    renderApp()
    await screen.findByText(/jobs .*"selectedJobId":"job-1".*magnet-created/)
    expect(create).toHaveBeenCalledTimes(1)
  })

  it('asks before using another identity', async () => {
    clickMagnet()
    signedInAs('bob')
    renderApp()
    await screen.findByText(/bob@example.test/)
    expect(create).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Add and start' }))
    await waitFor(() => expect(create).toHaveBeenCalledWith(expect.objectContaining({ source_value: MAGNET })))
  })

  it('asks before using a link without the handler key', async () => {
    clickMagnet('forged')
    signedInAs('alice')
    renderApp()
    await screen.findByRole('button', { name: 'Add and start' })
    expect(create).not.toHaveBeenCalled()
  })

  it('waits for the forced password change', async () => {
    clickMagnet()
    signedInAs('alice', { force_password_change: true })
    renderApp()
    await screen.findByText('dashboard')
    expect(create).not.toHaveBeenCalled()
  })

  it('shows a missing default configuration', async () => {
    const { ApiError } = await import('@/api/client')
    create.mockRejectedValue(new ApiError('No default destination config found', 400))
    clickMagnet()
    signedInAs('alice')
    renderApp()
    await screen.findByText('No default destination is configured or enabled.')
  })
})
