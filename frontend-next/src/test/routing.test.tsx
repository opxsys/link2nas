// Sign-in routes and redirects through the real <App />, with a fake API.
import { MemoryRouter, useLocation } from 'react-router-dom'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import { fireEvent } from '@testing-library/dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '@/App'
import { clearToken, getStoredToken, storeToken } from '@/api/auth'
import { invalidateMe } from '@/lib/useMe'

// Only the routing is under test: the pages behind the sign-in are placeholders.
vi.mock('@/components/layout/AppShell', async () => {
  const { Outlet } = await import('react-router-dom')
  return { default: () => <Outlet /> }
})
vi.mock('@/pages/Dashboard', () => ({ default: () => <p>dashboard page</p> }))
vi.mock('@/pages/Settings', () => ({ default: () => <p>settings page</p> }))

const user = { id: 'u1', email: 'u1@example.test', role: 'user', preferred_language: 'en' }
let signedIn: boolean
let forceChange: boolean

function answer(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

function fakeApi(input: RequestInfo | URL) {
  const path = new URL(String(input), 'https://link2nas.test').pathname
  const session = { token: 'tok', user: { ...user, force_password_change: forceChange } }
  if (path === '/api/v2/me') return answer(signedIn ? 200 : 401, { ...user, force_password_change: forceChange })
  if (path === '/api/v2/setup/status') return answer(200, { setup_required: false, single_user_mode: false })
  if (['/api/v2/auth/login', '/api/v2/auth/oidc/complete', '/api/v2/public/magic-login/confirm'].includes(path)) {
    signedIn = true
    return answer(200, session)
  }
  return answer(404, { error: 'not faked' })
}

let location = ''
function Probe() {
  const current = useLocation()
  location = current.pathname
  return null
}

function open(path: string) {
  return render(<MemoryRouter initialEntries={[path]}><App /><Probe /></MemoryRouter>)
}

beforeEach(() => {
  localStorage.clear()
  sessionStorage.clear()
  invalidateMe()
  signedIn = false
  forceChange = false
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => fakeApi(input)))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('protected routes', () => {
  it('sends a visitor without a session to the login page', async () => {
    open('/dashboard')
    await waitFor(() => expect(location).toBe('/login'))
    expect(screen.queryByText('dashboard page')).toBeNull()
  })

  it('leaves the page when the session expires', async () => {
    signedIn = true
    storeToken('tok')
    open('/dashboard')
    await screen.findByText('dashboard page')
    signedIn = false
    clearToken() // client.ts does this before announcing the expiry
    window.dispatchEvent(new Event('auth-expired'))
    await waitFor(() => expect(location).toBe('/login'))
  })
})

describe('sign-in', () => {
  async function signInLocally() {
    open('/login')
    await waitFor(() => expect(document.querySelector('input[type="password"]')).not.toBeNull())
    const field = (type: string) => document.querySelector(`input[type="${type}"]`)!
    fireEvent.change(field('email'), { target: { value: user.email } })
    fireEvent.change(field('password'), { target: { value: 'not-a-real-password' } })
    fireEvent.submit(document.querySelector('form')!)
  }

  it('opens the home page after a local sign-in', async () => {
    await signInLocally()
    await screen.findByText('dashboard page')
    expect(getStoredToken()).toBe('tok')
  })

  it('opens the settings when the password must be changed', async () => {
    forceChange = true
    await signInLocally()
    await screen.findByText('settings page')
  })

  it('completes an OIDC callback', async () => {
    open('/oidc/callback')
    await screen.findByText('dashboard page')
    expect(getStoredToken()).toBe('tok')
  })

  it('completes a magic link', async () => {
    open('/magic-login?token=abc')
    await screen.findByText('dashboard page', undefined, { timeout: 3000 })
    expect(getStoredToken()).toBe('tok')
  })

  it('refuses a magic link without a token', async () => {
    open('/magic-login')
    await waitFor(() => expect(document.querySelector('a[href="/login"]')).not.toBeNull())
    expect(location).toBe('/magic-login')
    expect(getStoredToken()).toBeNull()
  })
})
