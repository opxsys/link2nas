// Single-user mode: no sign-in, and nothing about other accounts anywhere.
// Run against an instance started with L2N_SINGLE_USER=1.
//   node single-user.mjs <env file> <out dir> [chromium|firefox|webkit]
import { mkdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { launch, openSession, readEnv, t } from './session.mjs'

const [envFile, out, engine = 'chromium'] = process.argv.slice(2)
const env = readEnv(envFile)
mkdirSync(out, { recursive: true })
const axe = process.env.AXE ? readFileSync(process.env.AXE, 'utf8') : null

const HIDDEN = ['users', 'announcements', 'sso', 'identity-proxy']
const SHOWN = ['overview', 'security', 'timeouts', 'emails', 'notifications', 'prowlarr', 'runtime',
  'general', 'cleanup', 'system-events', 'maintenance']

const failures = []
const expect = (ok, what) => { if (!ok) { failures.push(what); console.log('KO', what) } }

const browser = await launch(engine)
for (const [width, height] of [[390, 844], [1440, 900]]) {
  const session = await openSession(browser, env, { width, height, mobile: width <= 1024 })
  const { page } = session
  const path = () => page.url().slice(env.BASE_URL.length)

  await session.goto('/login')
  expect(!await page.locator('input[type="password"]').count(), `${width}: a sign-in form in single-user mode (${path()})`)
  await session.goto('/announcements')
  expect(!path().startsWith('/announcements'), `${width}: announcements reachable`)
  for (const id of HIDDEN) {
    await session.goto(`/admin?section=${id}`)
    const current = await page.locator('main [aria-current="page"]').first().getAttribute('href').catch(() => null)
    expect(current?.endsWith('section=overview'), `${width}: hidden section ${id} shows ${current}`)
  }
  const offered = await page.locator('main .sections-list a').evaluateAll((links) =>
    links.map((a) => new URL(a.href).searchParams.get('section')))
  expect(HIDDEN.every((id) => !offered.includes(id)) && SHOWN.every((id) => offered.includes(id)),
    `${width}: administration sections are ${offered.join(', ')}`)

  for (const id of [...SHOWN.map((s) => `/admin?section=${s}`), '/notifications', '/maintenance']) {
    await session.goto(id)
    const overflow = await page.evaluate(() => document.querySelector('main').scrollWidth - document.querySelector('main').clientWidth)
    expect(overflow <= 0, `${width} ${id}: ${overflow}px of horizontal scroll`)
    if (axe) {
      await page.addScriptTag({ content: axe })
      const found = await page.evaluate(async () => (await window.axe.run(document)).violations.map((v) => v.id))
      expect(!found.length, `${width} ${id}: axe ${found.join(', ')}`)
    }
  }
  await session.goto('/admin?section=security')
  expect(!await page.locator('#sec-pw-min-length').count(), `${width}: password policy shown without accounts`)
  await page.screenshot({ path: join(out, `${engine}-security-${width}.png`), fullPage: true })

  await session.goto('/dashboard')
  await page.locator(width < 768 ? 'button[data-account]' : 'button[data-menu]').click()
  const offeredActions = await page.locator('dialog[open]').innerText()
  expect(!offeredActions.includes(t('signOut')), `${width}: sign out offered`)
  expect(!session.errors.length, `${width}: script errors ${session.errors.join(' | ')}`)
  await session.close()
  console.log(width, 'checked')
}
await browser.close()
console.log(failures.length ? `${failures.length} failures` : `${engine}: all checks passed`)
process.exit(failures.length ? 1 : 0)
