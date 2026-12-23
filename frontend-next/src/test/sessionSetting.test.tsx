import { render, cleanup, fireEvent, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import AdminSecurityFields from '@/pages/Admin/AdminSecurityFields'
import { en } from '@/i18n/en'
import { fr } from '@/i18n/fr'

const ttl = {
  invitation_ttl_hours: 48, password_reset_ttl_hours: 2, magic_login_ttl_minutes: 15,
  email_verification_ttl_hours: 24, session_inactivity_minutes: 30,
}
const policy = {
  min_length: 10, require_uppercase: false, require_lowercase: false, require_number: false, require_special: false,
}

afterEach(cleanup)

describe('session inactivity setting', () => {
  function field(onTokenTtl = vi.fn()) {
    render(<AdminSecurityFields tokenTtl={ttl} passwordPolicy={policy} onTokenTtl={onTokenTtl} onPasswordPolicy={vi.fn()} />)
    return document.getElementById('sec-ttl-session_inactivity_minutes') as HTMLInputElement
  }

  it('lets the administrator choose 0, and says what it means', () => {
    const change = vi.fn()
    const input = field(change)
    expect(input.min).toBe('0')
    expect(screen.getByText((text) => text.includes(en.adminSessionInactivityRange))).toBeTruthy()
    fireEvent.change(input, { target: { value: '0' } })
    expect(change).toHaveBeenCalledWith('session_inactivity_minutes', 0)
    expect(fr.adminSessionInactivityRange).toContain('désactivé')
  })

  it('an emptied field is not sent as 0', () => {
    const change = vi.fn()
    fireEvent.change(field(change), { target: { value: '' } })
    expect(change.mock.calls[0][1]).toBeNaN()
  })
})
