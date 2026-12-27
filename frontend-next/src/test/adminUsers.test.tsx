// Accounts: every action of beta.10 is offered under its name, each for the right account.
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import AdminUsers from '@/pages/Admin/AdminUsers'
import { userActions } from '@/pages/Admin/userActions'
import { resolveAdminSection } from '@/pages/Admin/admin.sections'
import * as api from '@/api/admin-users'
import type { RealUser } from '@/pages/Admin/admin.types'

vi.mock('@/api/admin-users', () => ({
  listUsers: vi.fn(), enableUser: vi.fn(), disableUser: vi.fn(), verifyUserEmail: vi.fn(),
  createInvitationLink: vi.fn(), createResetLink: vi.fn(), sendInvitationEmail: vi.fn(), sendResetEmail: vi.fn(),
}))
const smtp = { smtpAvailable: true, smtpLoading: false }
vi.mock('@/lib/useSmtpStatus', () => ({ useSmtpStatus: () => smtp }))
vi.mock('@/lib/useMe', () => ({ useMe: () => ({ me: { preferred_language: 'en' } }), invalidateMe: vi.fn() }))

const user = (over: Partial<RealUser> = {}) => ({
  id: 'u1', email: 'ada@example.test', display_name: 'Ada', is_active: true, email_verified: false,
  is_super_admin: false, created_at: '2026-01-02T10:00:00Z', last_login_at: null, account_expires_at: null,
  ...over,
}) as RealUser

const ids = (u: RealUser) => userActions(u).map((a) => a.id)

// jsdom has no native dialog.
beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function () { this.setAttribute('open', '') }
  HTMLDialogElement.prototype.close = function () { this.removeAttribute('open') }
})
beforeEach(() => { smtp.smtpAvailable = true; vi.mocked(api.listUsers).mockResolvedValue([user()]) })
afterEach(() => { cleanup(); vi.clearAllMocks() })

async function openActions() {
  render(<MemoryRouter><AdminUsers /></MemoryRouter>)
  fireEvent.click(await screen.findByRole('button', { name: 'Actions : Ada' }))
  return screen.getByRole('dialog', { name: 'Ada' })
}

describe('account actions', () => {
  it('offers enable or disable, and verification only when it is missing', () => {
    expect(ids(user())).toEqual(['disable', 'verifyEmail', 'invitationLink', 'invitationEmail', 'resetLink', 'resetEmail', 'delete'])
    expect(ids(user({ is_active: false, email_verified: true })))
      .toEqual(['enable', 'invitationLink', 'invitationEmail', 'resetLink', 'resetEmail', 'delete'])
  })

  it('writes every action out and runs the chosen one', async () => {
    vi.mocked(api.disableUser).mockResolvedValue(user({ is_active: false }))
    const dialog = await openActions()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Disable account' }))
    await waitFor(() => expect(api.disableUser).toHaveBeenCalledWith('u1'))
    expect(await screen.findByText('Disabled', { selector: 'li span' })).toBeTruthy()
  })

  it('shows the link to hand over, even without a clipboard', async () => {
    vi.mocked(api.createResetLink).mockResolvedValue({ reset_url: 'http://nas.test/reset-password?token=abc' } as never)
    const dialog = await openActions()
    fireEvent.click(within(dialog).getByRole('button', { name: /reset link/i }))
    expect(await screen.findByText('http://nas.test/reset-password?token=abc')).toBeTruthy()
    expect(screen.getByRole('status').textContent).toContain('Copy the link below.')
  })

  it('says why e-mails cannot be sent without a mail server', async () => {
    smtp.smtpAvailable = false
    const dialog = await openActions()
    const send = within(dialog).getByRole('button', { name: /send invitation/i }) as HTMLButtonElement
    expect(send.disabled).toBe(true)
    expect(dialog.textContent).toMatch(/SMTP/)
  })
})

describe('keyboard focus', () => {
  const trigger = () => screen.getByRole('button', { name: 'Actions : Ada' })

  it('comes back to "Actions" after an action', async () => {
    vi.mocked(api.disableUser).mockResolvedValue(user({ is_active: false }))
    const dialog = await openActions()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Disable account' }))
    await waitFor(() => expect(api.disableUser).toHaveBeenCalled())
    await waitFor(() => expect(document.activeElement).toBe(trigger()))
  })

  it('comes back to "Actions" when deleting is given up', async () => {
    const dialog = await openActions()
    fireEvent.click(within(dialog).getByRole('button', { name: /delete/i }))
    fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(document.activeElement).toBe(trigger()))
  })
})

describe('administration addresses', () => {
  it('keeps the addresses of beta.10 and hides the multi-user sections', () => {
    expect(resolveAdminSection('users', false)).toBe('users')
    expect(resolveAdminSection('users', true)).toBe('overview')
    expect(resolveAdminSection('identity-proxy', true)).toBe('overview')
    expect(resolveAdminSection('system-events', true)).toBe('system-events')
    expect(resolveAdminSection(null, false)).toBe('overview')
    expect(resolveAdminSection('nope', false)).toBe('overview')
  })
})
