// The signed-in shell at every width (findings F11, F14, F15, F21, F25): menu
// shape and width, overflow, touch targets, one visible title per page.
//   CHROMIUM_PATH=<chrome> node navigation.mjs <env file> <out dir> [chromium|firefox|webkit]
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { PRIVATE } from './pages.mjs'
import { launch, openSession, readEnv, signIn } from './session.mjs'

const [envFile, out, engine = 'chromium'] = process.argv.slice(2)
const env = readEnv(envFile)
const browser = await launch(engine)
const token = await signIn(env)
mkdirSync(out, { recursive: true })

const WIDTHS = [320, 360, 390, 767, 768, 820, 1024, 1279, 1280, 1440, 1920, 2560]
const problems = []
const expect = (ok, message) => { if (!ok) problems.push(message) }

/** Phones and tablets are touch screens; Firefox cannot emulate a mobile one. */
const open = (width, height = 900) => openSession(browser, env, {
  token, width, height, mobile: width <= 1024 && engine !== 'firefox',
})

const shell = (page) => page.evaluate(() => {
  const nav = document.querySelector('nav[aria-label="Navigation principale"]')
  const column = nav.closest('header')
  const box = nav.getBoundingClientRect()
  const main = document.querySelector('main')
  const controls = [...document.querySelectorAll('button, a[href]')].filter((el) => !el.closest('main'))
  return {
    menu: column ? 'side' : 'bottom',
    width: Math.round((column ?? nav).getBoundingClientRect().width),
    bottomGap: Math.round(window.innerHeight - box.bottom),
    overflow: document.documentElement.scrollWidth - window.innerWidth,
    pageScroll: document.documentElement.scrollHeight - window.innerHeight,
    mainWidth: Math.round(main.firstElementChild.getBoundingClientRect().width),
    small: controls.filter((el) => {
      const r = el.getBoundingClientRect()
      return r.width > 1 && r.height > 1 && (r.height < 44 || r.width < 44)
    }).map((el) => `${(el.getAttribute('aria-label') ?? el.textContent).trim().slice(0, 30)} ${Math.round(el.getBoundingClientRect().width)}×${Math.round(el.getBoundingClientRect().height)}`),
    clipped: [...nav.querySelectorAll('.truncate')].filter((el) => el.scrollWidth > el.clientWidth + 1).map((el) => el.textContent),
  }
})

for (const width of WIDTHS) {
  const session = await open(width)
  await session.goto('/jobs')
  const found = await shell(session.page)
  const label = `${width}px`
  // The bottom bar keeps 4 px on each side.
  const wanted = width < 768 ? ['bottom', width - 8] : width < 1280 ? ['side', 84] : ['side', 208]
  expect(found.menu === wanted[0] && found.width === wanted[1], `${label}: menu ${found.menu} ${found.width}px, expected ${wanted.join(' ')}px`)
  if (found.menu === 'bottom') expect(found.bottomGap >= 0 && found.bottomGap <= 8, `${label}: bottom bar ${found.bottomGap}px from the edge`)
  expect(found.overflow <= 0, `${label}: ${found.overflow}px of horizontal scroll`)
  expect(found.pageScroll <= 0, `${label}: the whole page scrolls by ${found.pageScroll}px`)
  expect(found.mainWidth <= 1360, `${label}: content ${found.mainWidth}px wide`)
  expect(!found.clipped.length, `${label}: menu labels cut: ${found.clipped.join(', ')}`)
  if (width <= 1024 && engine !== 'firefox') expect(!found.small.length, `${label}: small targets: ${found.small.join(' | ')}`)
  console.log(label, found.menu, found.width, 'content', found.mainWidth)
  await session.page.screenshot({ path: join(out, `${engine}-jobs-${width}.png`) })
  expect(!session.errors.length, `${label}: script error ${session.errors[0]}`)
  await session.close()
}

// A phone held sideways: the page scrolls and every entry stays reachable.
{
  const session = await open(844, 360)
  const { page } = session
  await session.goto('/jobs')
  const found = await shell(page)
  expect(found.overflow <= 0, `844×360: ${found.overflow}px of horizontal scroll`)
  await page.screenshot({ path: join(out, `${engine}-sideways.png`) })
  for (const name of ['button[data-menu]', 'button[data-account]']) {
    await page.locator(name).scrollIntoViewIfNeeded()
    expect(await page.locator(name).isVisible(), `844×360: ${name} cannot be reached`)
    await page.locator(name).click()
    await page.locator('[role="dialog"]').waitFor({ timeout: 3000 })
      .catch(() => problems.push(`844×360: ${name} opens nothing`))
    await page.keyboard.press('Escape')
  }
  await session.close()
}

// Every page shows exactly one title, and the tab is named after it.
for (const width of [390, 1440]) {
  const session = await open(width)
  for (const item of PRIVATE) {
    await session.goto(item.path)
    const { titles, tab } = await session.page.evaluate(() => ({
      titles: [...document.querySelectorAll('h1')].filter((h) => h.getBoundingClientRect().width > 1).map((h) => h.textContent),
      tab: document.title,
    }))
    expect(titles.length === 1, `${width}px ${item.name}: ${titles.length} titles (${titles.join(' / ')})`)
    expect(tab.length > 0 && tab !== 'undefined', `${width}px ${item.name}: tab title "${tab}"`)
  }
  await session.close()
}

// The windows of the shell, the banner and the unknown address, to look at.
for (const [width, mobile] of [[1440, 'desktop'], [1024, 'tablet'], [390, 'phone']]) {
  for (const theme of ['light', 'dark']) {
    const session = await openSession(browser, env, { token, theme, width, height: width === 390 ? 844 : 900, mobile: width <= 1024 && engine !== 'firefox' })
    const { page } = session
    const shot = (name) => page.screenshot({ path: join(out, `${engine}-${theme}-${mobile}-${name}.png`) })
    await session.goto('/dashboard')
    await shot('home')
    const banner = page.getByRole('region', { name: "Bannière d'annonce" })
    await banner.waitFor({ timeout: 4000 }).catch(() => problems.push(`${width}px ${theme}: no announcement banner`))
    if (await banner.count()) {
      const closed = (await banner.boundingBox()).height
      const title = banner.locator('button[aria-expanded]')
      if (await title.count()) {
        await title.click()
        await shot('banner-open')
        await title.click()
      }
      expect(closed <= (width < 768 ? 106 : 54), `${width}px: the banner takes ${Math.round(closed)}px`)
    }
    for (const name of ['menu', 'account']) {
      await page.locator(`button[data-${name}]`).click()
      await page.locator('[role="dialog"]').waitFor()
      await shot(name)
      await page.keyboard.press('Escape')
    }
    await session.goto('/adresse-inconnue')
    await shot('not-found')
    await session.close()
  }
}

await browser.close()
console.log(problems.length ? problems.join('\n') : `${engine}: navigation checks pass`)
process.exit(problems.length ? 1 : 0)
