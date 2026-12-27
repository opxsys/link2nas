// Protected routes, the three sign-in methods, navigation and sign-out.
import { admin, api, mailPath } from '../lib/instance.mjs'

export function authScenarios({ page, at, goto, stored, signIn, signOut }) {
  return [
    ['ProtectedRoute: no session goes to /login', async () => {
      for (const path of ['/dashboard', '/jobs', '/settings', '/admin']) {
        await goto(path)
        await at('/login')
      }
    }],
    ['local sign-in: wrong password stays, right one opens /dashboard', async () => {
      const refused = page.waitForResponse((r) => r.url().endsWith('/api/v2/auth/login'))
      await signIn('wrong-password')
      if ((await refused).ok()) throw new Error('wrong password accepted')
      await at('/login')
      await signIn()
      await at('/dashboard')
    }],
    ['authenticated /login and / redirect to /dashboard; legacy /next redirects', async () => {
      for (const path of ['/login', '/', '/next/dashboard']) {
        await goto(path)
        await at('/dashboard')
      }
    }],
    ['sidebar links, then browser back/forward', async () => {
      const seen = []
      for (const name of ['jobs', 'announcements', 'prowlarr', 'notifications', 'settings', 'admin',
        'maintenance', 'dashboard']) {
        // Three entries are always in view; the others are behind "Menu".
        let link = page.locator(`nav[aria-label="Main navigation"] a[href="/${name}"]`)
        if (!(await link.count())) {
          await page.click('button[data-menu]')
          link = page.getByRole('dialog').locator(`a[href="/${name}"]`)
          if (!(await link.count())) {
            await page.keyboard.press('Escape')
            continue
          }
        }
        await link.click()
        await at('/' + name)
        seen.push(name)
      }
      if (seen.length < 6) throw new Error('only ' + seen.join())
      await page.goBack()
      await at('/' + seen.at(-2))
      await page.goForward()
      await at('/' + seen.at(-1))
    }],
    ['settings: ?section= direct load, reload, unknown value', async () => {
      const rendered = new Set()
      const sections = ['account', 'providers', 'destinations', 'api-keys', 'notifications', 'magnet',
        'accessibility']
      for (const section of sections) {
        await goto(`/settings?section=${section}`)
        await page.reload()
        await at(`/settings?section=${section}`)
        await page.waitForTimeout(500)
        rendered.add((await page.locator('main').innerText()).slice(0, 600))
      }
      if (rendered.size < sections.length) throw new Error('distinct sections: ' + rendered.size)
      await goto('/settings?section=nope')
      await page.locator('main').waitFor()
    }],
    ['account menu opens /settings', async () => {
      await goto('/dashboard')
      await page.click('button[data-account]')
      await page.getByText('My Account', { exact: true }).click()
      await at('/settings')
    }],
    ['sign-out: token cleared, back button stays protected', async () => {
      await goto('/jobs')
      await at('/jobs')
      await signOut()
      if (await stored('link2nas_token')) throw new Error('token kept')
      await page.goBack()
      await at('/login')
    }],
    ['magic link: sign-in, then single use', async () => {
      await api('/api/v2/public/magic-login/request', { email: admin.email })
      const link = await mailPath('magic-login')
      await goto(link)
      await at('/dashboard')
      if (!(await stored('link2nas_token'))) throw new Error('no token')
      await signOut()
      await goto(link)
      await page.locator('a[href="/login"]').first().waitFor()
      if (await stored('link2nas_token')) throw new Error('reused link signed in')
    }],
    ['OIDC callback: refused without provider session', async () => {
      await goto('/oidc/callback')
      await page.locator('a[href="/login"]').first().click()
      await at('/login')
    }],
    ['OIDC callback: success (provider exchange SIMULATED)', async () => {
      const { body } = await api('/api/v2/auth/login', admin)
      await page.route('**/api/v2/auth/oidc/complete', (route) => route.fulfill({ json: body }))
      await goto('/oidc/callback')
      await at('/dashboard')
      await page.unroute('**/api/v2/auth/oidc/complete')
      if (!(await stored('link2nas_token'))) throw new Error('no token')
    }],
  ]
}
