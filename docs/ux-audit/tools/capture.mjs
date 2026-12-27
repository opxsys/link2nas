// Screenshots, axe, horizontal overflow and script errors for every screen.
//   AXE=<axe.min.js> CHROMIUM_PATH=<chrome> node capture.mjs <env file> <out dir> [theme,…]
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { PRIVATE, PUBLIC, WINDOWS } from './pages.mjs'
import { launch, openSession, readEnv, signIn, THEMES } from './session.mjs'

const [envFile, out, only] = process.argv.slice(2)
const env = readEnv(envFile)
const axe = readFileSync(process.env.AXE, 'utf8')
const DESKTOP = { width: 1440, height: 900 }
const PHONE = { width: 390, height: 844, mobile: true }
const SHOTS = { light: ['desktop', 'phone'], dark: ['desktop', 'phone'], 'high-contrast': ['desktop'], colorblind: ['desktop'], auto: [] }
const results = []
mkdirSync(join(out, 'shots'), { recursive: true })

async function measure(session, label) {
  const { page } = session
  await page.addScriptTag({ content: axe })
  const violations = await page.evaluate(async () => (await window.axe.run(document, { resultTypes: ['violations'] }))
    .violations.map((v) => ({
      id: v.id,
      nodes: v.nodes.length,
      sample: v.nodes.slice(0, 3).map((n) => `${n.target.join(' ')} | ${(n.any[0]?.message ?? n.failureSummary ?? '').slice(0, 160)}`),
    })))
  const layout = await page.evaluate(() => ({
    overflow: document.documentElement.scrollWidth - window.innerWidth,
    small: [...document.querySelectorAll('button, input, select, textarea, a[href]')].filter((el) => {
      const box = el.getBoundingClientRect()
      return box.width > 0 && box.height > 0 && box.height < 44 && !el.closest('p')
    }).length,
    /** How far the open window sticks out of the screen, in pixels. */
    outside: [...document.querySelectorAll('dialog[open]')].reduce((worst, el) => {
      const box = el.getBoundingClientRect()
      return Math.max(worst, -box.left, -box.top, box.right - window.innerWidth, box.bottom - window.innerHeight, el.scrollWidth - el.clientWidth)
    }, 0),
    figtree: document.fonts.check('16px Figtree') && [...document.fonts].some((f) => f.family.includes('Figtree') && f.status === 'loaded'),
  }))
  results.push({ ...label, violations, ...layout, errors: session.errors.splice(0) })
}

const browser = await launch()
const token = await signIn(env)
const failures = []

for (const theme of only ? only.split(',') : THEMES) {
  for (const [viewport, size] of [['desktop', DESKTOP], ['phone', PHONE]]) {
    if (viewport === 'phone' && !['light', 'dark'].includes(theme)) continue
    for (const group of ['public', 'private', 'window']) {
      // PHONE_WINDOWS=1 also opens the windows on a phone, to check that they fit.
      if (group === 'window' && viewport === 'phone' && !process.env.PHONE_WINDOWS) continue
      const session = await openSession(browser, env, { theme, ...size, token: group === 'public' ? null : token })
      const list = { public: PUBLIC, private: PRIVATE, window: WINDOWS }[group]
      // SCREENS=name,name limits a second run to the screens being fixed.
      for (const item of list.filter((s) => !process.env.SCREENS || process.env.SCREENS.split(',').includes(s.name))) {
        const name = group === 'window' ? `window-${item.name}` : item.name
        try {
          await session.goto(item.path)
          await item.prepare?.(session.page)
          if (item.opener) {
            await item.opener(session.page).click({ timeout: 4000 })
            await session.page.waitForTimeout(250)
          }
          await measure(session, { theme, viewport, name })
          if (SHOTS[theme].includes(viewport)) {
            await session.page.screenshot({ path: join(out, 'shots', `${theme}-${viewport}-${name}.png`) })
          }
        } catch (error) {
          failures.push(`${theme} ${viewport} ${name}: ${error.message.split('\n')[0]}`)
        }
      }
      await session.close()
    }
  }
}
await browser.close()
writeFileSync(join(out, 'results.json'), JSON.stringify(results, null, 1))
const sticking = results.filter((r) => r.outside > 1).map((r) => `${r.viewport} ${r.name} +${Math.round(r.outside)}px`)
console.log('windows outside the screen:', sticking.join(', ') || 'none')

const total = {}
for (const r of results) for (const v of r.violations) {
  total[r.theme] ??= {}
  total[r.theme][v.id] = (total[r.theme][v.id] ?? 0) + v.nodes
}
console.log('screens measured:', results.length, ' failed to open:', failures.length)
for (const failure of failures) console.log('  !!', failure)
console.log('axe violation nodes by theme:', JSON.stringify(total))
console.log('screens with a violation:', results.filter((r) => r.violations.length).length)
console.log('horizontal overflow:', results.filter((r) => r.overflow > 1).map((r) => `${r.theme}/${r.viewport}/${r.name}+${r.overflow}`).join(' ') || 'none')
console.log('script errors:', results.reduce((n, r) => n + r.errors.length, 0))
console.log('phone targets under 44 px (light):', results.filter((r) => r.theme === 'light' && r.viewport === 'phone').reduce((n, r) => n + r.small, 0))
console.log('screens using Figtree:', results.filter((r) => r.figtree).length)
