// Administration, notifications, announcements, system state and the sign-in
// pages (findings F12, F13, F16, F20, F24, F26, F27, F28): at every width,
// nothing sticks out of its box, nothing is silently cut, and what is touched
// is big enough.
//   node admin.mjs <env file> <out dir> [chromium|firefox|webkit]
import { mkdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { ADMIN, PUBLIC, WINDOWS } from './pages.mjs'
import { THEMES, launch, openSession, readEnv, signIn } from './session.mjs'

const [envFile, out, engine = 'chromium'] = process.argv.slice(2)
const env = readEnv(envFile)
mkdirSync(out, { recursive: true })
const axe = process.env.AXE ? readFileSync(process.env.AXE, 'utf8') : null

const WIDTHS = [[320, 800], [360, 800], [390, 844], [768, 1024], [820, 1180], [1024, 768], [1280, 800], [1440, 900], [1920, 1080], [2560, 1440], [844, 390]]
const PAGES = [
  ...ADMIN.map((id) => [`admin-${id}`, `/admin?section=${id}`]),
  ['user-create', '/admin?section=users&action=create'],
  ['notifications', '/notifications'],
  ['announcements', '/announcements'],
  ['maintenance', '/maintenance'],
  ['not-found', '/adresse-inconnue'],
]
const SIGNED_OUT = PUBLIC.map((p) => [p.name, p.path])
const OPENED = ['user-actions', 'user-delete', 'sso-add', 'sso-delete', 'menu', 'account']
// English the interface must not show in French. Server data stays as written.
const ENGLISH = /\b(Loading|Failed to|Please|Unknown error|Not configured|Save changes|Delete user|Last login|Never|of free|free of|indexers|Debug mode)\b/

const failures = []
const expect = (ok, what) => { if (!ok) { failures.push(what); console.log('KO', what) } }

const browser = await launch(engine)
const token = await signIn(env)

/** Layout facts of the page or of the window on top of it. */
const facts = (page) => page.evaluate((english) => {
  const root = document.documentElement
  const main = document.querySelector('main')
  const dialog = document.querySelector('dialog[open]')
  const scope = dialog ?? main ?? document.body
  const name = (el) => `${el.tagName.toLowerCase()} « ${(el.getAttribute('aria-label') || el.textContent || el.type || '').trim().replace(/\s+/g, ' ').slice(0, 40)} »`
  const shown = (el) => { const r = el.getBoundingClientRect(); return r.width > 1 && r.height > 1 }
  const scrolls = (el) => {
    for (let at = el.parentElement; at && at !== scope; at = at.parentElement) {
      if (['auto', 'scroll'].includes(getComputedStyle(at).overflowX)) return true
    }
    return false
  }
  const texts = [...scope.querySelectorAll('button, a, p, h1, h2, h3, h4, dt, dd, label, li, span, legend')]
    .filter((el) => shown(el) && !el.closest('.sr-only'))
  const edge = scope.getBoundingClientRect().right
  return {
    overflow: [root, ...(main ? [main] : []), ...(dialog ? [dialog] : [])]
      .map((el) => el.scrollWidth - el.clientWidth).reduce((a, b) => Math.max(a, b), 0),
    bleed: texts.filter((el) => !scrolls(el) && (el.getBoundingClientRect().right > Math.min(edge, window.innerWidth) + 1
      || (el.clientWidth > 1 && el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).overflowX === 'visible'))).map(name),
    cut: texts.filter((el) => el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).textOverflow === 'ellipsis'
      && !el.title && !el.closest('nav, aside, header, [data-banner]')).map(name),
    small: [...scope.querySelectorAll('button, a[href], select, input, textarea, summary')].filter((el) => {
      // Hidden file inputs and ticks are hit through their label, measured with them.
      const hit = ['checkbox', 'radio'].includes(el.type)
        ? el.closest('label') ?? (el.id && document.querySelector(`label[for="${el.id}"]`)) ?? el : el
      const r = el.getBoundingClientRect()
      const box = hit.getBoundingClientRect()
      // A link inside a sentence has the height of its line.
      const inline = el.tagName === 'A' && getComputedStyle(el).display === 'inline'
      return !inline && r.width > 1 && r.height > 1 && (box.height < 43.5 || box.width < 43.5)
    }).map(name),
    titles: main ? main.querySelectorAll('h1').length : 1,
    lang: root.lang,
    english: (scope.innerText.match(new RegExp(english)) ?? [null])[0],
  }
}, ENGLISH.source)

async function checkAxe(page, where) {
  if (!axe) return
  await page.addScriptTag({ content: axe })
  const violations = await page.evaluate(async () => (await window.axe.run(document)).violations
    .map((v) => `${v.id} (${v.nodes.length}) ${v.nodes[0].html.slice(0, 120)}`))
  expect(!violations.length, `${where}: axe ${violations.join(', ')}`)
}

function check(found, label, width) {
  expect(found.overflow <= 0, `${label}: ${found.overflow}px of horizontal scroll`)
  expect(!found.bleed.length, `${label}: sticks out ${found.bleed.slice(0, 4).join(', ')}`)
  expect(!found.cut.length, `${label}: cut without a way to read it ${found.cut.slice(0, 4).join(', ')}`)
  expect(found.titles === 1, `${label}: ${found.titles} page titles`)
  expect(found.lang === 'fr', `${label}: document language ${found.lang}`)
  expect(!found.english, `${label}: English left « ${found.english} »`)
  if (width <= 1024) expect(!found.small.length, `${label}: small targets ${found.small.slice(0, 5).join(', ')}`)
}

for (const [width, height] of WIDTHS) {
  const touch = width <= 1024
  for (const [pages, signedIn] of [[PAGES, true], [SIGNED_OUT, false]]) {
    const session = await openSession(browser, env, { token: signedIn ? token : null, width, height, mobile: touch })
    for (const [name, path] of pages) {
      await session.goto(path)
      const label = `${width} ${name}`
      check(await facts(session.page), label, width)
      if ([390, 820, 1440].includes(width)) {
        await checkAxe(session.page, label)
        await session.page.screenshot({ path: join(out, `${engine}-${name}-${width}.png`), fullPage: true })
      }
    }
    expect(!session.errors.length, `${width}: script errors ${session.errors.join(' | ')}`)
    await session.close()
  }
  const session = await openSession(browser, env, { token, width, height, mobile: touch })
  for (const item of WINDOWS.filter((w) => OPENED.includes(w.name))) {
    await session.goto(item.path)
    if (item.name === 'menu' && !await session.page.locator('button[data-menu]').isVisible()) continue
    try {
      await item.prepare?.(session.page)
      await item.opener(session.page).click({ timeout: 5000 })
      await session.page.locator('dialog[open]').waitFor({ timeout: 5000 })
      await session.page.waitForTimeout(250)
    } catch (error) {
      expect(false, `${width} window ${item.name}: ${error.message.split('\n')[0]}`)
      continue
    }
    check(await facts(session.page), `${width} window ${item.name}`, width)
  }
  await session.close()
  console.log(width, 'checked')
}

// The five themes on a phone, where the rows fold.
for (const theme of THEMES.filter((name) => name !== 'light')) {
  const session = await openSession(browser, env, { token, theme, width: 390, height: 844, mobile: true })
  for (const [name, path] of PAGES) {
    await session.goto(path)
    await checkAxe(session.page, `390 ${theme} ${name}`)
  }
  await session.close()
}
await openSession(browser, env, { token }).then((s) => s.close()) // back to the light theme
await browser.close()
console.log(failures.length ? `${failures.length} failures` : `${engine}: all checks passed`)
process.exit(failures.length ? 1 : 0)
