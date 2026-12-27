// Shared by capture.mjs and keyboard.mjs: a browser signed in to the demo instance.
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import * as playwright from '../../../scripts/tests/e2e/node_modules/playwright-core/index.mjs'

export const THEMES = ['light', 'dark', 'high-contrast', 'colorblind', 'auto']
const BACKEND_THEME = { dark: 'night', 'high-contrast': 'high_contrast' }

const dictionary = readFileSync(fileURLToPath(new URL('../../../frontend-next/src/i18n/fr.ts', import.meta.url)), 'utf8')
/** French label of a translation key, so the scripts follow the interface. */
export function t(key) {
  const found = dictionary.match(new RegExp(`^\\s*${key}:\\s*(['"\`])((?:\\\\.|(?!\\1).)*)\\1`, 'm'))
  if (!found) throw new Error(`unknown translation key: ${key}`)
  return found[2].replace(/\\(.)/g, '$1')
}

export function readEnv(file) {
  return Object.fromEntries(readFileSync(file, 'utf8').trim().split('\n').map((line) => {
    const cut = line.indexOf('=')
    return [line.slice(0, cut), line.slice(cut + 1)]
  }))
}

export async function launch(engine = 'chromium') {
  return playwright[engine].launch({
    executablePath: engine === 'chromium' ? process.env.CHROMIUM_PATH || undefined : undefined,
  })
}

export async function api(env, method, path, token, body) {
  const send = () => fetch(env.BASE_URL + path, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { 'X-Api-Key': token } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  })
  // Sent again once: the server may close an idle connection just as it is reused.
  // Only a sign-in and a theme pass here, both safe to repeat.
  const response = await send().catch(send)
  if (!response.ok) throw new Error(`${method} ${path}: ${response.status}`)
  return response.json()
}

export async function signIn(env) {
  return (await api(env, 'POST', '/api/v2/auth/login', null, { email: env.ADMIN_EMAIL, password: env.ADMIN_PASSWORD })).token
}

export async function openSession(browser, env, { token, theme = 'light', width = 1440, height = 900, mobile = false }) {
  if (token) await api(env, 'PATCH', '/api/v2/me', token, { ui_theme: BACKEND_THEME[theme] ?? theme })
  const context = await browser.newContext({
    viewport: { width, height },
    // "auto" follows the system: check it against a dark one.
    colorScheme: theme === 'auto' ? 'dark' : 'light',
    reducedMotion: 'reduce',
    locale: 'fr-FR',
    // hasTouch gives a coarse pointer in the three engines; Firefox has no mobile viewport.
    ...(mobile ? { hasTouch: true, ...(browser.browserType().name() === 'firefox' ? {} : { isMobile: true }) } : {}),
  })
  await context.addInitScript(([value, chosen]) => {
    localStorage.setItem('link2nas-theme', chosen)
    localStorage.setItem('link2nas-lang', 'fr')
    if (value) localStorage.setItem('link2nas_token', value)
  }, [token ?? null, theme])
  const page = await context.newPage()
  const errors = []
  page.on('pageerror', (error) => errors.push(error.message))
  return {
    page,
    errors,
    async goto(path) {
      await page.goto(env.BASE_URL + path)
      await page.waitForLoadState('networkidle', { timeout: 8000 }).catch(() => {})
      await page.waitForTimeout(250)
    },
    close: () => context.close(),
  }
}
