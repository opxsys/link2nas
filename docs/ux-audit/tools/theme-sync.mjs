// The five theme settings: chosen on the Accessibility page, saved on the server,
// and applied again by a browser that has never seen this account.
//   node theme-sync.mjs <env file>
import { launch, openSession, readEnv, signIn, t, THEMES } from './session.mjs'

const env = readEnv(process.argv[2])
const browser = await launch('chromium')
const token = await signIn(env)

const LABEL = { auto: 'themeAuto', light: 'themeLight', dark: 'themeDark', 'high-contrast': 'themeHighContrast', colorblind: 'themeColorblind' }
const STORED = { dark: 'night', 'high-contrast': 'high_contrast' }
/** The class on <html>; "auto" follows the (dark) system of the second browser. */
const APPLIED = { auto: 'dark', light: '', dark: 'dark', 'high-contrast': 'high-contrast', colorblind: 'colorblind' }

const saved = async () => {
  const response = await fetch(`${env.BASE_URL}/api/v2/me`, { headers: { 'X-Api-Key': token } })
  return (await response.json()).ui_theme
}

let failed = 0
for (const theme of THEMES) {
  // Start from another setting, so that the click is what changes it.
  const first = await openSession(browser, env, { token, theme: theme === 'light' ? 'dark' : 'light' })
  await first.goto('/settings?section=accessibility')
  await first.page.getByRole('button', { name: new RegExp(`^${t(LABEL[theme])}`) }).first().click()
  await first.page.waitForTimeout(800)
  const stored = await saved()
  await first.close()

  const context = await browser.newContext({ colorScheme: theme === 'auto' ? 'dark' : 'light' })
  await context.addInitScript((value) => localStorage.setItem('link2nas_token', value), token)
  const page = await context.newPage()
  await page.goto(`${env.BASE_URL}/dashboard`)
  await page.waitForLoadState('networkidle')
  const applied = await page.evaluate(() => ['dark', 'high-contrast', 'colorblind'].filter((name) => document.documentElement.classList.contains(name)).join(' '))
  await context.close()

  const ok = stored === (STORED[theme] ?? theme) && applied === APPLIED[theme]
  if (!ok) failed += 1
  console.log(ok ? 'OK' : 'KO', theme, `stored=${stored}`, `applied="${applied}"`)
}
await browser.close()
console.log(`themes kept by the server: ${THEMES.length - failed}/${THEMES.length}`)
process.exit(failed ? 1 : 0)
