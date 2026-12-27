// Settings and Prowlarr (findings F10, F23, F26, F28, F29): a section per
// address, a list or a selector according to the room, results that can be read
// and added on a phone.
//   node settings.mjs <env file> <out dir> [chromium|firefox|webkit]
import { mkdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { WINDOWS } from './pages.mjs'
import { THEMES, launch, openSession, readEnv, signIn, t } from './session.mjs'

const [envFile, out, engine = 'chromium'] = process.argv.slice(2)
const env = readEnv(envFile)
mkdirSync(out, { recursive: true })
const axe = process.env.AXE ? readFileSync(process.env.AXE, 'utf8') : null

const WIDTHS = [[320, 800], [360, 800], [390, 844], [768, 1024], [820, 1180], [1024, 768], [1280, 800], [1440, 900], [1920, 1080], [2560, 1440], [844, 390]]
const SECTIONS = ['providers', 'destinations', 'account', 'accessibility', 'api-keys', 'notifications', 'prowlarr', 'magnet', 'space']

const failures = []
const expect = (ok, what) => { if (!ok) { failures.push(what); console.log('KO', what) } }

const browser = await launch(engine)
const token = await signIn(env)
const open = (width, height, theme = 'light') =>
  openSession(browser, env, { token, theme, width, height, mobile: width <= 1024 })

/** Layout facts of the page or of the window on top of it. */
const facts = (page) => page.evaluate(() => {
  const main = document.querySelector('main')
  const dialog = document.querySelector('dialog[open]')
  const scope = dialog ?? main
  const seen = (el) => !!el && el.offsetParent !== null
  return {
    overflow: [document.documentElement, main, ...(dialog ? [dialog] : [])]
      .map((el) => el.scrollWidth - el.clientWidth).reduce((a, b) => Math.max(a, b), 0),
    select: seen(document.querySelector('.sections-select select')),
    list: seen(document.querySelector('.sections-list a')),
    room: document.querySelector('.sections')?.clientWidth ?? 0,
    small: [...scope.querySelectorAll('button, a[href], select, input, textarea, summary')].filter((el) => {
      // Hidden file inputs and ticks are hit through their label, measured with them.
      const hit = ['checkbox', 'radio'].includes(el.type) ? el.closest('label') ?? el : el
      const r = el.getBoundingClientRect()
      const box = hit.getBoundingClientRect()
      return r.width > 1 && r.height > 1 && (box.height < 43.5 || box.width < 43.5)
    }).map((el) => `${el.tagName} ${(el.getAttribute('aria-label') || el.textContent.trim() || el.type).slice(0, 30)}`),
  }
})

async function checkAxe(page, where) {
  if (!axe) return
  await page.addScriptTag({ content: axe })
  const violations = await page.evaluate(async () => (await window.axe.run(document)).violations
    .map((v) => `${v.id} (${v.nodes.length}) ${v.nodes[0].html.slice(0, 120)}`))
  expect(!violations.length, `${where}: axe ${violations.join(', ')}`)
}

function check(found, label, width) {
  expect(found.overflow <= 0, `${label}: ${found.overflow}px of horizontal scroll`)
  if (width <= 1024) expect(!found.small.length, `${label}: small targets ${found.small.join(', ')}`)
}

async function search(session, query = 'debian') {
  await session.goto('/prowlarr')
  const box = session.page.locator(`main input[aria-label="${t('prowlarrSearchQuery')}"]`)
  await box.fill(query)
  await box.press('Enter')
  await session.page.locator('.results-table tbody tr').first().waitFor({ timeout: 15000 })
  // The search button gets its colours back over a short transition: measure after it.
  await session.page.waitForFunction(() => [...document.querySelectorAll('main form button[type=submit]')]
    .every((button) => !button.disabled && !button.getAnimations().length), null, { timeout: 5000 })
}

/** What can be read and reached of the first results. */
const results = (page) => page.evaluate(() => {
  const rows = [...document.querySelectorAll('.results-table tbody tr')]
  const inView = (el) => {
    const r = el.getBoundingClientRect()
    return r.width > 1 && r.left >= -0.5 && r.right <= window.innerWidth + 0.5
  }
  return {
    rows: rows.length,
    cut: rows.filter((row) => {
      const title = row.querySelector('.col-title p')
      return title.scrollWidth > title.clientWidth + 1
    }).length,
    outside: rows.filter((row) => [...row.querySelectorAll('td, .add-button')].some((el) => !inView(el))).length,
    header: document.querySelector('.results-table thead')?.offsetParent !== null,
    select: document.querySelector('.results-sort')?.offsetParent !== null,
  }
})

async function widths() {
  for (const [width, height] of WIDTHS) {
    const session = await open(width, height)
    const { page } = session
    for (const section of SECTIONS) {
      await session.goto(`/settings?section=${section}`)
      const found = await facts(page)
      const label = `settings ${section} ${width}×${height}`
      check(found, label, width)
      expect(found.select !== found.list, `${label}: ${found.select ? 'both a list and a selector' : 'no way to change section'}`)
      expect(found.list === (found.room >= 768), `${label}: list ${found.list} for ${found.room}px`)
      await page.screenshot({ path: join(out, `${engine}-${section}-${width}.png`), fullPage: true })
    }
    await search(session)
    check(await facts(page), `prowlarr ${width}×${height}`, width)
    const found = await results(page)
    expect(found.rows > 0 && !found.cut && !found.outside, `prowlarr ${width}: ${found.rows} rows, ${found.cut} titles cut, ${found.outside} outside`)
    expect(found.header !== found.select, `prowlarr ${width}: header ${found.header}, selector ${found.select}`)
    await page.screenshot({ path: join(out, `${engine}-prowlarr-${width}.png`) })
    console.log(`${width}×${height} checked`)
    await session.close()
  }
}

async function address() {
  const session = await open(390, 844)
  const { page } = session
  await session.goto('/settings')
  const select = page.locator('.sections-select select')
  expect(await select.inputValue() === 'account', 'the bare address does not open the account')
  await select.selectOption('destinations')
  await page.waitForURL(/section=destinations/)
  await page.reload()
  await select.waitFor()
  expect(await select.inputValue() === 'destinations', 'reload loses the section')
  await page.goBack()
  await page.waitForURL(/\/settings$/)
  await page.waitForFunction(() => document.querySelector('.sections-select select')?.value === 'account', null, { timeout: 5000 }).catch(() => {})
  expect(await select.inputValue() === 'account', 'back does not return to the previous section')
  await session.close()
}

async function add() {
  for (const [width, height] of [[390, 844], [1440, 900]]) {
    const session = await open(width, height)
    const { page } = session
    await search(session, `essai ${engine} ${width} ${Date.now()}`)
    const rows = page.locator('.results-table tbody tr')
    const button = (row) => rows.nth(row).locator('.add-button')

    // The server refuses: nothing was created, and it can be tried again.
    await page.route('**/api/v2/prowlarr/jobs', (r) => r.fulfill({ status: 400, contentType: 'application/json', body: '{"error":"No default provider config found"}' }))
    await button(0).click()
    await rows.nth(0).getByText(t('itemRefused'), { exact: true }).waitFor({ timeout: 8000 })
    expect(await button(0).count() === 1, `${width}: no second try after a refusal`)
    await page.unroute('**/api/v2/prowlarr/jobs')
    // The answer is lost: it may exist, so no second send.
    await page.route('**/api/v2/prowlarr/jobs', (r) => r.abort())
    await button(1).click()
    await rows.nth(1).getByText(t('itemUnknown'), { exact: true }).waitFor({ timeout: 8000 })
    expect(await button(1).count() === 0, `${width}: a lost answer can be sent again`)
    await page.unroute('**/api/v2/prowlarr/jobs')
    // F31: this instance reaches no provider, so the job is created and cannot start.
    await button(2).click()
    await rows.nth(2).getByText(t('itemNotStarted'), { exact: true }).waitFor({ timeout: 30000 })
    check(await facts(page), `prowlarr outcomes ${width}`, width)
    await checkAxe(page, `prowlarr outcomes ${width}`)
    await page.screenshot({ path: join(out, `${engine}-prowlarr-resultats-${width}.png`), fullPage: width < 768 })
    await rows.nth(2).getByRole('link', { name: t('viewJob') }).click()
    await page.waitForURL(/\/jobs$/)
    expect(!session.errors.length, `script errors: ${session.errors.join(' | ')}`)
    await session.close()
  }
}

async function controls() {
  const session = await open(1440, 900)
  const { page } = session
  await search(session)
  // Sorting from the keyboard.
  const header = page.locator('.results-table th.col-title')
  await header.locator('button').focus()
  await page.keyboard.press('Enter')
  const first = await header.getAttribute('aria-sort')
  await page.keyboard.press('Enter')
  const second = await header.getAttribute('aria-sort')
  expect(!!first && !!second && first !== second, `keyboard sort: ${first} then ${second}`)
  // Escape closes a filter and gives the focus back.
  const filter = page.locator('main form button[aria-expanded]').first()
  await filter.click()
  expect(await filter.getAttribute('aria-expanded') === 'true', 'the filter does not open')
  await checkAxe(page, 'filter open')
  await page.keyboard.press('Escape')
  expect(await filter.getAttribute('aria-expanded') === 'false', 'Escape leaves the filter open')
  expect(await filter.evaluate((el) => el === document.activeElement), 'the focus does not return to the filter')
  await session.close()

  const phone = await open(360, 800)
  await search(phone)
  for (const toggle of await phone.page.locator('main form button[aria-expanded]').all()) {
    await toggle.click()
    check(await facts(phone.page), `filter ${await toggle.textContent()} 360`, 360)
    await phone.page.keyboard.press('Escape')
  }
  // A saved search can be removed by touch.
  await phone.page.getByRole('button', { name: t('prowlarrSaveSearchBtn') }).click()
  await phone.page.getByRole('textbox', { name: t('prowlarrSaveSearchName') }).fill(`Images de distribution ${engine}`)
  await phone.page.getByRole('button', { name: t('prowlarrSaveSearchConfirm'), exact: true }).click()
  check(await facts(phone.page), 'saved search 360', 360)
  const remove = phone.page.getByRole('button', { name: new RegExp(t('prowlarrDeleteSaved')) })
  expect(await remove.isVisible(), 'no visible way to delete a saved search')
  await remove.click()
  expect(await remove.count() === 0, 'the saved search stays')
  await phone.close()
}

async function windows() {
  for (const [width, height] of [[360, 800], [1440, 900]]) {
    for (const item of WINDOWS.filter((w) => w.path.startsWith('/settings'))) {
      const session = await open(width, height)
      await session.goto(item.path)
      await item.opener(session.page).click()
      await session.page.locator('dialog[open]').waitFor({ timeout: 8000 })
      check(await facts(session.page), `${item.name} ${width}`, width)
      await checkAxe(session.page, `${item.name} ${width}`)
      await session.page.screenshot({ path: join(out, `${engine}-fenetre-${item.name}-${width}.png`) })
      await session.close()
    }
  }
  console.log('windows checked')
}

async function themes() {
  for (const theme of THEMES) {
    for (const [width, height] of [[390, 844], [1440, 900]]) {
      const session = await open(width, height, theme)
      for (const section of SECTIONS) {
        await session.goto(`/settings?section=${section}`)
        await checkAxe(session.page, `${theme} ${width} ${section}`)
      }
      await search(session)
      await checkAxe(session.page, `${theme} ${width} prowlarr`)
      await session.page.screenshot({ path: join(out, `${engine}-prowlarr-${theme}-${width}.png`) })
      await session.close()
    }
    console.log(theme, 'axe checked')
  }
}

await widths()
await address()
await add()
await controls()
await windows()
if (axe) await themes()
await browser.close()
console.log(failures.length ? `${failures.length} failures` : 'OK settings and Prowlarr checks')
process.exit(failures.length ? 1 : 0)
