// The home and new-job pages (findings F2, F3, F17, F18, F22, F31): the drop
// field on the first screen, readable counts, what a submission says, and the
// first run of a new installation.
//   node home.mjs <env file> <out dir> [chromium|firefox|webkit]
//   node home.mjs <env file> <out dir> <engine> --first-run   (instance started with L2N_EMPTY=1)
import { randomBytes } from 'node:crypto'
import { mkdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { THEMES, launch, openSession, readEnv, signIn, t } from './session.mjs'

const [envFile, out, engine = 'chromium', mode] = process.argv.slice(2)
const env = readEnv(envFile)
mkdirSync(out, { recursive: true })
const axe = process.env.AXE ? readFileSync(process.env.AXE, 'utf8') : null

const WIDTHS = [[320, 800], [360, 800], [390, 844], [768, 1024], [820, 1180], [1024, 768], [1280, 800], [1440, 900], [1920, 1080], [2560, 1440], [844, 390]]
const LONG = 'Une.compilation'
// New at each run: a link already sent is answered as an existing job.
const MAGNET = `magnet:?xt=urn:btih:${randomBytes(20).toString('hex')}&dn=Controle.navigateur.${engine}`

const failures = []
const expect = (ok, what) => { if (!ok) { failures.push(what); console.log('KO', what) } }

const browser = await launch(engine)
const token = await signIn(env)
const open = (width, height, theme = 'light') =>
  openSession(browser, env, { token, theme, width, height, mobile: width <= 1024 && engine !== 'firefox' })

const api = async (method, path, body) => {
  const response = await fetch(env.BASE_URL + path, {
    method, headers: { 'Content-Type': 'application/json', 'X-Api-Key': token }, body: body && JSON.stringify(body),
  })
  if (!response.ok) throw new Error(`${method} ${path}: ${response.status}`)
}

/** Layout facts of the page shown. */
const facts = (page) => page.evaluate(([long, create]) => {
  const main = document.querySelector('main')
  const bottom = main.getBoundingClientRect().bottom
  const send = main.querySelector('form button[type="submit"]')
    ?? [...main.querySelectorAll('button')].find((el) => el.textContent.trim() === create)
  const counts = [...main.querySelectorAll('ul a p')]
  const name = [...main.querySelectorAll('.col-name span')].find((span) => span.textContent.startsWith(long))
  const scope = document.querySelector('dialog[open]') ?? main
  return {
    overflow: [document.documentElement, main].map((el) => el.scrollWidth - el.clientWidth).reduce((a, b) => Math.max(a, b), 0),
    fieldFirst: !!send && send.getBoundingClientRect().bottom <= bottom,
    counts: counts.length / 2,
    clipped: counts.filter((p) => p.scrollWidth > p.clientWidth + 1 || p.scrollHeight > p.clientHeight + 1).length,
    nameCut: name ? name.scrollHeight > name.clientHeight + 1 || name.scrollWidth > name.clientWidth + 1 : null,
    codes: /\b(realdebrid|alldebrid)\b/.test(main.innerText),
    dated: /\d{2}\/\d{2}\/\d{4}/.test(main.querySelector('tbody tr')?.innerText ?? ''),
    wide: [...main.querySelectorAll('tbody td')].filter((cell) => cell.offsetParent && cell.scrollWidth > cell.clientWidth + 1 && !cell.classList.contains('col-destination')).length,
    small: [...scope.querySelectorAll('button, a[href], select, input, textarea, summary')].filter((el) => {
      const r = el.getBoundingClientRect()
      // A checkbox is hit through its label; the label is measured with it.
      const box = el.type === 'checkbox' ? el.closest('label').getBoundingClientRect() : r
      return r.width > 1 && r.height > 1 && (box.height < 43.5 || box.width < 43.5)
    }).map((el) => `${el.tagName} ${(el.getAttribute('aria-label') || el.textContent.trim()).slice(0, 30)}`),
  }
}, [LONG, t('createJob')])

async function checkAxe(page, where) {
  if (!axe) return
  await page.addScriptTag({ content: axe })
  const violations = await page.evaluate(async () => (await window.axe.run(document)).violations.map((v) => `${v.id} (${v.nodes.length})`))
  expect(!violations.length, `${where}: axe ${violations.join(', ')}`)
}

const field = (page) => page.getByRole('textbox', { name: t('dropLabel') })
const send = (page) => page.getByRole('button', { name: t('send'), exact: true })

async function firstRun() {
  for (const [width, height] of [[390, 844], [1440, 900]]) {
    const session = await open(width, height)
    const { page } = session
    await session.goto('/dashboard')
    const found = await facts(page)
    expect(await page.getByRole('heading', { name: t('stepsTitle') }).count() === 1, `${width}: no first steps`)
    expect(await field(page).count() === 0, `${width}: a field nothing can be sent from`)
    expect(found.counts === 0, `${width}: counts shown on a new installation`)
    expect(found.overflow <= 0, `${width}: ${found.overflow}px of horizontal scroll`)
    if (width <= 1024 && engine !== 'firefox') expect(!found.small.length, `${width}: small targets ${found.small.join(', ')}`)
    expect(await page.getByRole('link', { name: new RegExp(t('configure')) }).count() === 2, `${width}: not two steps left`)
    await checkAxe(page, `first run ${width}`)
    await page.screenshot({ path: join(out, `${engine}-premier-${width}.png`) })
    await session.close()
  }
  // Each step leaves once done.
  const session = await open(1440, 900)
  const { page } = session
  await session.goto('/dashboard')
  await page.getByRole('link', { name: new RegExp(t('stepProvider')) }).click()
  expect(page.url().endsWith('/settings?section=providers'), `provider step leads to ${page.url()}`)
  await api('POST', '/api/v2/providers', { provider_type: 'realdebrid', name: 'Mon débrideur', api_key: 'fictif', is_default: true })
  await session.goto('/dashboard')
  expect(await page.getByRole('heading', { name: t('stepsTitle') }).count() === 0, 'steps stay once a provider is there')
  expect(await field(page).count() === 1, 'no drop field once a provider is there')
  expect(await page.getByRole('link', { name: t('addDestination') }).count() === 1, 'no way to add a destination')
  expect(await page.getByText(t('dropLinksOnly')).count() === 1, 'does not say links only')
  await page.screenshot({ path: join(out, `${engine}-premier-fournisseur.png`) })
  await session.close()
}

async function widths() {
  for (const [width, height] of WIDTHS) {
    const session = await open(width, height)
    const { page } = session
    for (const path of ['/dashboard', '/jobs/new']) {
      await session.goto(path)
      const found = await facts(page)
      const label = `${path} ${width}×${height}`
      expect(found.overflow <= 0, `${label}: ${found.overflow}px of horizontal scroll`)
      if (width <= 1024 && engine !== 'firefox') expect(!found.small.length, `${label}: small targets ${found.small.join(', ')}`)
      // A very short screen scrolls; elsewhere the button shows at once, on a phone for both pages.
      if (height >= 700 && (path === '/dashboard' || width < 768)) expect(found.fieldFirst, `${label}: the send button is not on the first screen`)
      if (path === '/dashboard') {
        expect(found.counts === 4 && !found.clipped, `${label}: ${found.counts} counts, ${found.clipped} clipped`)
        if (width < 768) expect(found.nameCut === false, `${label}: the long name is cut or missing`)
        expect(!found.codes, `${label}: a provider code is shown`)
        expect(found.dated && !found.wide, `${label}: ${found.dated ? `${found.wide} cells overflow` : 'no date on the recent jobs'}`)
      }
      await page.screenshot({ path: join(out, `${engine}-${path === '/dashboard' ? 'accueil' : 'nouveau'}-${width}.png`) })
    }
    if (engine !== 'firefox') console.log(`${width}×${height} checked`)
    await session.close()
  }
}

async function journeys() {
  const session = await open(1440, 900)
  const { page } = session
  await session.goto('/dashboard')
  // A count leads to its jobs.
  await page.getByRole('link', { name: new RegExp(t('dashFailedToday')) }).click()
  await page.waitForURL(/status=failed/)
  expect(await page.locator('main select').first().inputValue() === 'failed', 'the list is not filtered on failed')

  // F31: this instance reaches no provider, so the job is created and cannot start.
  await session.goto('/dashboard')
  await field(page).fill(MAGNET)
  await send(page).click()
  await page.getByText(t('itemNotStarted'), { exact: true }).waitFor({ timeout: 30000 })
  expect(await page.getByText(t('itemRefused'), { exact: true }).count() === 0, 'a created job is called not created')
  expect(await field(page).inputValue() === '', 'the link stays in the field')
  await checkAxe(page, 'outcome')
  await page.screenshot({ path: join(out, `${engine}-resultat.png`) })
  await page.getByRole('link', { name: t('viewJob') }).click()
  await page.waitForURL(/\/jobs$/)
  await page.locator('aside h2').filter({ hasText: `Controle.navigateur.${engine}` }).waitFor({ timeout: 8000 })

  // A refusal and a lost answer keep what was typed.
  for (const [route, state] of [
    [(r) => r.fulfill({ status: 400, contentType: 'application/json', body: '{"error":"No default provider config found"}' }), 'itemRefused'],
    [(r) => r.abort(), 'itemUnknown'],
  ]) {
    await session.goto('/dashboard')
    await page.route('**/api/v2/jobs/bulk', route)
    await field(page).fill('https://example.invalid/fichier.iso')
    await send(page).click()
    await page.getByText(t(state), { exact: true }).waitFor({ timeout: 8000 })
    expect(await field(page).inputValue() !== '', `${state}: the link is lost`)
    await page.screenshot({ path: join(out, `${engine}-${state}.png`) })
    await page.unroute('**/api/v2/jobs/bulk')
  }

  // The .torrent link opens the right tab.
  await session.goto('/dashboard')
  await page.getByRole('link', { name: t('sendTorrents') }).click()
  await page.getByRole('tab', { name: t('tabTorrent') }).waitFor()
  expect(await page.getByRole('tab', { name: t('tabTorrent') }).getAttribute('aria-selected') === 'true', 'not the .torrent tab')

  // A real .torrent file through the form, to the real server.
  await page.locator('input[type="file"]').setInputFiles({
    name: `controle-${engine}.torrent`, mimeType: 'application/x-bittorrent',
    buffer: Buffer.from(`d4:infod6:lengthi1e4:name16:${randomBytes(8).toString('hex')}12:piece lengthi16384e6:pieces20:${'x'.repeat(20)}ee`),
  })
  await page.getByRole('button', { name: t('createJob'), exact: true }).click()
  await page.getByText(t('itemNotStarted'), { exact: true }).waitFor({ timeout: 30000 })
  await page.screenshot({ path: join(out, `${engine}-torrent.png`) })

  // Keyboard: from the field to the send button.
  await session.goto('/dashboard')
  await field(page).fill('x')
  await field(page).focus()
  await page.keyboard.press(engine === 'webkit' ? 'Alt+Tab' : 'Tab')
  expect(await page.evaluate(() => document.activeElement.type) === 'submit', 'Tab does not reach Send')
  expect(!session.errors.length, `script errors: ${session.errors.join(' | ')}`)
  await session.close()
}

async function themes() {
  for (const theme of THEMES) {
    for (const [width, height] of [[390, 844], [1024, 768], [1440, 900]]) {
      const session = await open(width, height, theme)
      for (const path of ['/dashboard', '/jobs/new']) {
        await session.goto(path)
        await checkAxe(session.page, `${theme} ${width} ${path}`)
        if (width === 1440 && path === '/dashboard') await session.page.screenshot({ path: join(out, `${engine}-${theme}.png`) })
      }
      await session.close()
    }
    console.log(theme, 'axe checked')
  }
}

if (mode === '--first-run') await firstRun()
else {
  await widths()
  await journeys()
  if (axe) await themes()
}
await browser.close()
console.log(failures.length ? `${failures.length} failures` : 'OK home page checks')
process.exit(failures.length ? 1 : 0)
