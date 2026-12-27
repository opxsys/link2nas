// Account links (invitation, password reset, e-mail verification), the identity
// proxy and what a plain user may reach. Mail is read from the SMTP sink.
import { admin, api, mailPath } from '../lib/instance.mjs'

const FIRST = 'e2e-first-password-1'
const NEXT = 'e2e-second-password-2'

export function accountScenarios({ page, at, goto, stored, signOut }, token) {
  async function newUser(email, extra = {}) {
    const { status, body } = await api('/api/v2/admin/users',
      { email, creation_mode: 'password', password: FIRST, preferred_language: 'en', ...extra }, token)
    if (status >= 300) throw new Error(`user not created: ${status}`)
    return body
  }
  async function link(user, kind, field) {
    const { status, body } = await api(`/api/v2/admin/users/${user.id}/${kind}`, {}, token)
    if (status >= 300) throw new Error(`${kind} refused: ${status}`)
    const url = new URL(body[field])
    return url.pathname + url.search
  }
  async function noSession() {
    await goto('/login')
    await page.evaluate(() => localStorage.removeItem('link2nas_token'))
  }
  async function signInAs(email, password) {
    await noSession()
    await goto('/login')
    await page.fill('input[type=email]', email)
    await page.fill('input[type=password]', password)
    await page.click('form button[type=submit]')
    await at('/dashboard')
  }
  async function choose(prefix, password, confirm = password) {
    await page.fill(`#${prefix}-pw`, password)
    await page.fill(`#${prefix}-confirm-pw`, confirm)
    await page.click('form button[type=submit]')
  }
  /** The application believes an identity proxy stands in front of it. */
  async function proxy(automatic) {
    await page.route('**/api/v2/public/app-info', async (route) => {
      const answer = await (await route.fetch()).json()
      await route.fulfill({ json: {
        ...answer, identity_proxy_enabled: true, identity_proxy_auto_login: automatic,
        identity_proxy_label: 'Access gate',
      } })
    })
  }
  /** What the server answers once the proxy is trusted: a session. */
  async function accept() {
    const { body } = await api('/api/v2/auth/login', admin)
    await page.route('**/api/v2/auth/identity-proxy/login', (route) => route.fulfill({ json: body }))
  }

  return [
    ['identity proxy: automatic sign-in (proxy answer SIMULATED)', async () => {
      await noSession()
      await proxy(true)
      await accept()
      await goto('/login')
      await at('/dashboard')
      if (!(await stored('link2nas_token'))) throw new Error('no token')
      await page.unrouteAll()
    }],
    ['identity proxy: a real refusal leads to the local form', async () => {
      await noSession()
      await proxy(true)
      await goto('/login')
      await page.getByRole('button', { name: 'Sign in manually' }).click()
      await page.locator('input[type=password]').waitFor()
      if (await stored('link2nas_token')) throw new Error('signed in without the proxy')
      await page.unrouteAll()
    }],
    ['identity proxy: its button on the sign-in form (answer SIMULATED)', async () => {
      await noSession()
      await proxy(false)
      await accept()
      await goto('/login')
      await page.getByRole('button', { name: 'Access gate' }).click()
      await at('/dashboard')
      await page.unrouteAll()
    }],
    ['invitation: mismatch kept on the form, then activated, link spent', async () => {
      const user = await newUser('invited@test.local')
      const path = await link(user, 'invitation', 'invitation_url')
      await noSession()
      await goto(path)
      await choose('invite', NEXT, NEXT + 'x')
      await page.getByText('Passwords do not match.').waitFor()
      await choose('invite', NEXT)
      await page.getByText('Account activated.', { exact: false }).waitFor()
      await goto(path)
      await page.getByText('This invitation link is invalid', { exact: false }).waitFor()
      await signInAs('invited@test.local', NEXT)
    }],
    ['password reset: a refused password stays on the form, a good one signs in', async () => {
      const user = await newUser('reset@test.local')
      const path = await link(user, 'password-reset-link', 'reset_url')
      await noSession()
      await goto(path)
      await choose('reset', 'short')
      await page.getByText(/at least 10 characters/).waitFor()
      await choose('reset', NEXT)
      await page.getByText('Password reset successfully.').waitFor()
      await signInAs('reset@test.local', NEXT)
    }],
    ['forgotten password: the mailed link opens the form', async () => {
      await newUser('forgot@test.local', { email_verified: true })
      await noSession()
      await goto('/login')
      await page.getByRole('button', { name: 'Forgot password?' }).click()
      await page.fill('#forgot-email', 'forgot@test.local')
      await page.click('form button[type=submit]')
      await page.getByText('Email sent').waitFor()
      await goto(await mailPath('reset-password'))
      await page.locator('#reset-pw').waitFor()
    }],
    ['e-mail verification: the mailed link verifies the address', async () => {
      await newUser('unverified@test.local')
      const { body } = await api('/api/v2/auth/login', { email: 'unverified@test.local', password: FIRST })
      const asked = await api('/api/v2/me/request-email-verification', {}, body.token)
      if (asked.status >= 300) throw new Error(`verification refused: ${asked.status}`)
      await noSession()
      await goto(await mailPath('verify-email'))
      await page.getByText('Email verified.', { exact: false }).waitFor()
      const me = await api('/api/v2/me', undefined, body.token)
      if (!me.body.email_verified_at && !me.body.email_verified) throw new Error('still unverified')
    }],
    ['a plain user: no administration, by menu or by address', async () => {
      await newUser('plain@test.local')
      await signInAs('plain@test.local', FIRST)
      await page.click('button[data-menu]')
      if (await page.getByRole('dialog').locator('a[href="/admin"]').count()) throw new Error('admin in menu')
      await page.keyboard.press('Escape')
      await goto('/admin')
      await page.getByText('Access denied').waitFor()
      await signOut()
    }],
  ]
}
