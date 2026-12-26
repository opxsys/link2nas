// The Jobs page at eight widths (findings F1, F6, F8, F9, F14, F19): the list's
// columns, the detail kept in view, keyboard, touch targets, axe, captures.
//   AXE=<axe.min.js> CHROMIUM_PATH=<chrome> node jobs.mjs <env file> <out dir> [chromium|firefox|webkit]
import { mkdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { launch, openSession, readEnv, signIn, t, THEMES } from './session.mjs'

const [envFile, out, engine = 'chromium'] = process.argv.slice(2)
const env = readEnv(envFile)
const browser = await launch(engine)
const token = await signIn(env)
const axe = process.env.AXE ? readFileSync(process.env.AXE, 'utf8') : null
mkdirSync(out, { recursive: true })

const WIDTHS = [[320, 800], [360, 800], [390, 844], [820, 1180], [1024, 768], [1280, 800], [1440, 900], [1920, 1080], [2560, 1440], [844, 390]]
const problems = []
const expect = (ok, message) => { if (!ok) problems.push(message) }
const LONG = 'Une.compilation'

const open = (width, height, theme = 'light') => openSession(browser, env, {
  token, width, height, theme, mobile: width <= 1024 && engine !== 'firefox',
})

/** What the list shows, measured on the page. */
const list = (page) => page.evaluate((long) => {
  const main = document.querySelector('main')
  const box = document.querySelector('.jobs-list')
  const rows = [...document.querySelectorAll('.jobs-table tbody tr')]
  const area = main.getBoundingClientRect()
  const shown = (selector) => {
    const cell = rows[0]?.querySelector(selector)
    return !!cell && getComputedStyle(cell).display !== 'none'
  }
  const names = rows.map((row) => row.querySelector('.col-name span'))
  const special = names.find((span) => span.textContent.startsWith(long))
  return {
    room: box.clientWidth,
    rows: rows.length,
    longFirst: !!special && names[0] === special,
    fully: rows.filter((row) => {
      const r = row.getBoundingClientRect()
      return r.top >= area.top && r.bottom <= area.bottom
    }).length,
    cut: names.filter((span) => span.scrollHeight > span.clientHeight + 1 || span.scrollWidth > span.clientWidth + 1).length,
    cutStatus: rows.filter((row) => {
      const cell = row.querySelector('.col-status')
      return cell.scrollWidth > cell.clientWidth + 1
    }).length,
    name: special ? Math.round(special.closest('td').getBoundingClientRect().width) : 0,
    columns: ['.col-size', '.col-destination', '.col-date'].map(shown),
    overflow: [document.documentElement, main, box].map((el) => el.scrollWidth - el.clientWidth).reduce((a, b) => Math.max(a, b), 0),
    filters: [...document.querySelectorAll('main select')].filter((el) => el.offsetParent && !el.closest('nav')).length,
    aside: !!document.querySelector('aside'),
  }
}, LONG)

/** Controls a finger cannot hit, in the page or in the open window. */
const small = (page) => page.evaluate(() => {
  const scope = document.querySelector('dialog[open]') ?? document.querySelector('main')
  return [...scope.querySelectorAll('button, a[href], select, input, summary')].filter((el) => {
    const r = el.getBoundingClientRect()
    return r.width > 1 && r.height > 1 && (r.height < 43.5 || r.width < 43.5)
  }).map((el) => {
    const r = el.getBoundingClientRect()
    return `${el.tagName} ${(el.getAttribute('aria-label') ?? el.textContent).trim().slice(0, 25)} ${Math.round(r.width)}×${Math.round(r.height)}`
  })
})

const violations = async (page) => {
  await page.addScriptTag({ content: axe })
  return page.evaluate(async () => (await window.axe.run(document, { resultTypes: ['violations'] }))
    .violations.map((v) => `${v.id} (${v.nodes.length}): ${v.nodes[0].target.join(' ')}`))
}

/** The open detail: where it is, and whether its start is on screen. */
const detail = (page, wide) => page.evaluate((isWide) => {
  const panel = document.querySelector(isWide ? 'aside' : 'dialog[open]')
  if (!panel) return null
  const title = panel.querySelector(isWide ? 'h2' : 'h3')
  if (!title) return null
  const r = title.getBoundingClientRect()
  const route = panel.querySelector('ol')
  const tabs = panel.querySelector('[role="tablist"]')
  const buttons = [...panel.querySelectorAll('button')].filter((b) => !b.closest('[role="tablist"]'))
  return {
    title: title.textContent,
    visible: r.top >= 0 && r.bottom <= window.innerHeight && r.left >= 0 && r.right <= window.innerWidth,
    routeVisible: route.getBoundingClientRect().bottom <= window.innerHeight,
    ordered: title.getBoundingClientRect().top < route.getBoundingClientRect().top
      && route.getBoundingClientRect().top < tabs.getBoundingClientRect().top,
    actions: buttons.length,
    overflow: panel.scrollWidth - panel.clientWidth,
    width: Math.round(panel.getBoundingClientRect().width),
  }
}, wide)

const scrollToLast = (page) => page.evaluate(() => {
  const rows = document.querySelectorAll('.jobs-table tbody tr')
  rows[rows.length - 1].scrollIntoView({ block: 'end' })
  return document.querySelector('main').scrollTop
})

for (const [width, height] of WIDTHS) {
  const session = await open(width, height)
  const { page } = session
  await session.goto('/jobs')
  const found = await list(page)
  const label = `${width}×${height}`
  // Under 520 px the size moves to the row's second level.
  const wanted = [true, found.room >= 760, found.room >= 960]
  expect(found.overflow <= 0, `${label}: ${found.overflow}px of horizontal scroll`)
  expect(found.columns.join() === wanted.join(), `${label}: columns ${found.columns} for ${found.room}px`)
  expect(!found.cutStatus, `${label}: ${found.cutStatus} statuses overflow their cell`)
  if (width < 768) {
    expect(found.filters === 0, `${label}: ${found.filters} filters not folded`)
    expect(found.cut === 0, `${label}: ${found.cut} names cut`)
  }
  expect(found.longFirst, `${label}: the very long name is not the first row`)
  if (width === 390) {
    // Once the announcement is out of the way: with the very long name in first
    // row, then on ordinary names alone (F6).
    await page.getByRole('button', { name: new RegExp(`^${t('ariaAnnDismiss')}`) }).click()
    const stressed = await list(page)
    expect(stressed.fully >= 7, `${label}: only ${stressed.fully} whole rows under the long name`)
    const hide = (value) => page.evaluate((display) => { document.querySelector('.jobs-table tbody tr').style.display = display }, value)
    await hide('none')
    const ordinary = await list(page)
    await hide('')
    expect(ordinary.fully >= 8, `${label}: only ${ordinary.fully} whole rows`)
    console.log(label, 'whole rows: with banner', found.fully, 'without', stressed.fully, 'ordinary names', ordinary.fully)
  }
  if (found.aside) expect(found.name > 220 || found.room < 700, `${label}: name column ${found.name}px`)
  await page.screenshot({ path: join(out, `${engine}-liste-${width}.png`) })
  if (width <= 1024 && engine !== 'firefox') {
    const targets = await small(page)
    expect(!targets.length, `${label}: ${targets.length} small targets: ${[...new Set(targets)].slice(0, 6).join(' | ')}`)
  }

  // F1: the last job of the page, opened from the bottom of the list.
  const before = await scrollToLast(page)
  const stuck = await page.evaluate(() => {
    const main = document.querySelector('main')
    const head = document.querySelector('.jobs-table thead th')
    if (!head.offsetParent) return null
    // On a very short screen the page scrolls, and the window is the edge.
    const top = Math.max(0, main.getBoundingClientRect().top)
    return Math.round(head.getBoundingClientRect().top - top)
  })
  if (stuck !== null) expect(stuck === 0, `${label}: list header ${stuck}px under the top once scrolled`)
  const last = page.locator('.jobs-table tbody tr').last()
  const name = await last.locator('.col-name span').textContent()
  await last.locator('button').click()
  await page.locator(found.aside ? 'aside h2' : 'dialog[open] h3').waitFor({ timeout: 8000 })
  const opened = await detail(page, found.aside)
  const scrolled = await page.evaluate(() => document.querySelector('main').scrollTop)
  expect(opened.visible && opened.routeVisible, `${label}: detail of the last job not in view`)
  expect(Math.abs(scrolled - before) < 2, `${label}: the list moved by ${scrolled - before}px when opening`)
  expect(opened.title === name, `${label}: detail title differs from the row name`)
  expect(opened.ordered, `${label}: detail order is wrong`)
  expect(opened.overflow <= 0, `${label}: detail scrolls sideways by ${opened.overflow}px`)
  await page.screenshot({ path: join(out, `${engine}-detail-${width}.png`) })
  if (width <= 1024 && engine !== 'firefox') {
    for (const tab of ['tabSummary', 'tabFiles', 'tabLinks']) {
      await page.getByRole('tab', { name: t(tab), exact: true }).click()
      const targets = await small(page)
      expect(!targets.length, `${label} ${tab}: ${targets.length} small targets: ${[...new Set(targets)].slice(0, 6).join(' | ')}`)
    }
  }
  console.log(label, 'list', found.room, found.aside ? `+ aside ${opened.width}` : '+ sheet', 'rows', found.fully, 'cut', found.cut, 'columns', found.columns.map(Number).join(''))
  expect(!session.errors.length, `${label}: script errors: ${session.errors.join(' | ')}`)
  await session.close()
}

// Keyboard: in to the detail, out with Escape, back on the row.
for (const [width, height] of [[1440, 900], [390, 844]]) {
  const session = await open(width, height)
  const { page } = session
  await session.goto('/jobs')
  const row = page.locator('.jobs-table tbody tr').nth(2).locator('button')
  await row.focus()
  await page.keyboard.press('Enter')
  const inside = width > 1000 ? 'aside' : 'dialog[open]'
  await page.locator(`${inside} [role="tablist"]`).waitFor({ timeout: 8000 })
  const focusIn = () => page.evaluate((s) => document.querySelector(s)?.contains(document.activeElement), inside)
  expect(await focusIn(), `${width}: keyboard focus not in the detail`)
  if (width < 1000) {
    for (let i = 0; i < 30; i++) await page.keyboard.press('Tab')
    expect(await focusIn(), `${width}: focus left the window`)
  }
  await page.keyboard.press('Escape')
  await page.locator(`${inside} [role="tablist"]`).waitFor({ state: 'detached', timeout: 4000 }).catch(() => {})
  expect(await page.locator('[role="tablist"]').count() === 0, `${width}: Escape did not close the detail`)
  expect(await row.evaluate((el) => el === document.activeElement), `${width}: focus not back on the row`)
  console.log(`${width}: keyboard checked`)
  await session.close()
}

// A selection survives a rotation or a resize, as a column or as a window.
{
  const session = await open(1440, 900)
  const { page } = session
  await session.goto('/jobs')
  await page.locator('.jobs-table tbody tr').nth(2).locator('button').click()
  const chosen = await page.locator('aside h2').textContent()
  await page.setViewportSize({ width: 800, height: 900 })
  await page.locator('dialog[open] h3').waitFor({ timeout: 8000 })
  expect(await page.locator('dialog[open] h3').textContent() === chosen, 'selection lost when narrowing')
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.locator('aside h2').waitFor({ timeout: 8000 })
  expect(await page.locator('aside h2').textContent() === chosen, 'selection lost when widening')
  expect(await page.locator('dialog[open]').count() === 0, 'window left open after widening')
  console.log('resize: selection kept')
  await session.close()
}

// The confirmation opens over the detail window and gives it back. Deletes one
// fictional job.
{
  const session = await open(390, 844)
  const { page } = session
  await session.goto('/jobs')
  const row = page.locator('.jobs-table tbody tr').nth(20)
  const name = await row.locator('.col-name span').textContent()
  await row.locator('button').click()
  const remove = page.locator('dialog[open]').first().getByRole('button', { name: t('delete'), exact: true })
  await remove.click()
  expect(await page.locator('dialog[open]').count() === 2, 'no confirmation over the detail')
  await page.keyboard.press('Escape')
  expect(await page.locator('dialog[open]').count() === 1, 'Escape closed more than the confirmation')
  expect(await remove.evaluate((el) => el === document.activeElement), 'focus not back on Delete')
  await remove.click()
  await page.getByRole('button', { name: t('deleteJobConfirm'), exact: true }).click()
  await page.waitForFunction(() => !document.querySelector('dialog[open]'), null, { timeout: 8000 }).catch(() => {})
  expect(await page.locator('dialog[open]').count() === 0, 'window still open after deleting')
  await page.waitForTimeout(500)
  expect(await page.getByRole('button', { name, exact: true }).count() === 0, 'deleted job still listed')
  console.log('delete from the window checked')
  await session.close()
}

// Every theme, list and detail, on a phone and a desktop.
if (axe) {
  for (const theme of THEMES) {
    for (const [width, height] of [[390, 844], [1024, 768], [1440, 900]]) {
      const session = await open(width, height, theme)
      const { page } = session
      await session.goto('/jobs')
      const found = await violations(page)
      for (const v of found) problems.push(`${theme} ${width} list: ${v}`)
      for (const [index, tab] of [[0, 'tabSummary'], [5, 'tabDestination'], [6, 'tabFiles']]) {
        if (await page.locator('[role="tablist"]').count() === 0) await page.locator('.jobs-table tbody tr').nth(index).locator('button').click()
        await page.locator('[role="tablist"]').waitFor({ timeout: 8000 })
        await page.getByRole('tab', { name: t(tab), exact: true }).click()
        for (const v of await violations(page)) problems.push(`${theme} ${width} job ${index}: ${v}`)
        if (theme === 'light' || theme === 'dark') await page.screenshot({ path: join(out, `${engine}-${theme}-${width}-job${index}.png`) })
        await page.getByRole('button', { name: t('close'), exact: true }).click()
      }
      await session.close()
    }
    console.log(theme, 'axe checked')
  }
  await openSession(browser, env, { token }).then((s) => s.close())
}

await browser.close()
console.log(problems.length ? problems.map((p) => `KO ${p}`).join('\n') : 'OK jobs page checks')
process.exit(problems.length ? 1 : 0)
