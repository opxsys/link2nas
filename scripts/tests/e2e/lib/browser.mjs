// Browser session and the few gestures shared by the scenarios.
import { chromium } from 'playwright-core'
import { BASE, admin } from './instance.mjs'

export async function openBrowser() {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || undefined })
  const context = await browser.newContext({ locale: 'en-US' })
  context.setDefaultTimeout(8000)
  const errors = []
  context.on('page', (page) => {
    page.on('pageerror', (e) => errors.push(e.message))
    page.on('console', (m) => {
      // Refused requests are expected (401, reused link); the app's own errors are not.
      if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) errors.push(m.text())
    })
  })
  const page = await context.newPage()

  const at = (path) => page.waitForURL((u) => u.pathname + u.search === path)
  return {
    browser, context, page, errors, at,
    goto: (path) => page.goto(BASE + path),
    stored: (key) => page.evaluate((k) => localStorage.getItem(k), key),
    async signIn(password = admin.password) {
      await page.fill('input[type=email]', admin.email)
      await page.fill('input[type=password]', password)
      await page.click('form button[type=submit]')
    },
    async signOut() {
      await page.click('header button[aria-haspopup=menu]')
      await page.getByText('Sign out', { exact: true }).click()
      await at('/login')
    },
  }
}
