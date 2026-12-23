// APP_VERSION is a release tag ("v3.7.0"), a bare number, or "unknown".
import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import AdminOverview from '@/pages/Admin/AdminOverview'
import { getMaintenanceStatus } from '@/api/admin-maintenance'
import { getGeneralSettings } from '@/api/admin-settings'

const unavailable = () => Promise.reject(new Error('unavailable'))

vi.mock('@/api/admin-maintenance', () => ({ getMaintenanceStatus: vi.fn() }))
vi.mock('@/api/admin-settings', () => ({ getGeneralSettings: vi.fn() }))
vi.mock('@/api/admin-smtp', () => ({ getSmtpSettings: vi.fn(() => unavailable()) }))
vi.mock('@/api/admin-runtime', () => ({ getRuntimeSettings: vi.fn(() => unavailable()) }))
vi.mock('@/api/admin-users', () => ({ listUsers: vi.fn(() => unavailable()) }))
vi.mock('@/api/admin-announcements', () => ({ listAnnouncements: vi.fn(() => unavailable()) }))

afterEach(cleanup)

describe('application version in the admin overview', () => {
  it.each([
    ['v3.7.0-beta.9', 'Link2NAS v3.7.0-beta.9'],
    ['3.7.0-beta.9', 'Link2NAS v3.7.0-beta.9'],
    ['unknown', 'Link2NAS unknown'],
  ])('displays %s as "%s"', async (version, expected) => {
    vi.mocked(getGeneralSettings).mockResolvedValue({ app_name: 'Link2NAS' } as never)
    vi.mocked(getMaintenanceStatus).mockResolvedValue({
      ok: true,
      generated_at: '2026-01-01T00:00:00Z',
      app: { name: 'Link2NAS', version },
      disk: { ok: true, percent_free: 50, free_bytes: 1024 },
      database: { ok: true, backend: 'sqlite' },
    } as never)

    render(<AdminOverview />)

    expect(await screen.findByText(expected)).toBeTruthy()
  })
})
