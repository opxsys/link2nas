// Every copy button over plain HTTP, where a page has no clipboard: the button
// is clicked, then what it copied is pasted back. Run it against the LAN address
// of an instance (instance.sh with L2N_LAN).
//   node clipboard.mjs <env file> <http://lan-address:port> [chromium|firefox|webkit]
import { api, launch, openSession, readEnv, signIn, t } from './session.mjs'

const [envFile, base, engine = 'chromium'] = process.argv.slice(2)
const env = { ...readEnv(envFile), BASE_URL: base }
const browser = await launch(engine)
const token = await signIn(env)

/** A job with links, one with several if there is one. */
async function withLinks() {
  const list = await api(env, 'GET', '/api/v2/jobs/page?per_page=200', token)
  let single = null
  for (const row of list.items.filter((item) => ['ready', 'completed', 'partially_ready'].includes(item.status))) {
    const job = await api(env, 'GET', `/api/v2/jobs/${row.id}`, token)
    const links = job.output_mode === 'per_file'
      ? job.output_links.map((link) => link.url).filter(Boolean)
      : [job.download_url].filter(Boolean)
    if (links.length > 1) return { job: row, links }
    if (links.length) single ??= { job: row, links }
  }
  if (!single) throw new Error('no job with a link in this instance')
  return single
}

/** What the clipboard holds, pasted into a field (inside the open window if any). */
async function pasted(page) {
  await page.evaluate(() => {
    const field = document.createElement('textarea')
    field.id = 'pasted'
    const windows = document.querySelectorAll('dialog[open]')
    ;(windows[windows.length - 1] ?? document.body).append(field)
    field.focus()
  })
  await page.keyboard.press('Control+V')
  const value = await page.locator('#pasted').inputValue()
  await page.locator('#pasted').evaluate((field) => field.remove())
  return value
}

/** Another value in the clipboard first, so that a button that does nothing is seen. */
async function clear(page) {
  await page.evaluate(() => {
    const field = document.createElement('textarea')
    field.value = 'rien'
    const windows = document.querySelectorAll('dialog[open]')
    ;(windows[windows.length - 1] ?? document.body).append(field)
    field.select()
    document.execCommand('copy')
    field.remove()
  })
}

let failed = 0
async function check(name, size, steps) {
  const session = await openSession(browser, env, { token, ...size })
  const { page } = session
  try {
    const { path, prepare, button, expected } = steps
    await session.goto(path)
    const want = await prepare(page)
    if (await page.evaluate(() => window.isSecureContext || Boolean(navigator.clipboard))) {
      throw new Error('this address has a clipboard: not the case under test')
    }
    await clear(page)
    await button(page).click()
    await page.waitForTimeout(200)
    const value = await pasted(page)
    if (!expected(value, want)) throw new Error(`pasted ${JSON.stringify(value.slice(0, 80))}`)
    if (session.errors.length) throw new Error(`script error: ${session.errors[0]}`)
    console.log('OK', name)
  } catch (error) {
    failed += 1
    console.log('KO', name, error.message.split('\n')[0])
  }
  await session.close()
}

const { job, links } = await withLinks()
const open = async (page) => {
  await page.getByText(job.name, { exact: true }).first().click()
  await page.getByRole('tab').first().waitFor()
}
const all = links.length > 1 ? t('copyAll') : t('copyLink')
const whole = (value) => value === links.join('\n')
for (const [device, size] of [['desktop', {}], ['phone', { width: 390, height: 844 }]]) {
  await check(`job action "${all}" (${device})`, size, {
    path: '/jobs', prepare: open, expected: whole,
    button: (page) => page.getByRole('button', { name: all, exact: true }),
  })
  await check(`one link of the links tab (${device})`, size, {
    path: '/jobs',
    prepare: async (page) => { await open(page); await page.getByRole('tab', { name: t('tabLinks') }).click() },
    expected: (value) => links.includes(value),
    button: (page) => page.getByRole('tabpanel').locator(`button[aria-label^="${t('copy')}"]`).first(),
  })
}
await check('new API key', {}, {
  path: '/settings?section=api-keys',
  prepare: async (page) => {
    await page.getByRole('button', { name: t('createKey') }).first().click()
    await page.getByPlaceholder(t('phKeyName')).fill(`essai ${engine} ${Date.now()}`)
    await page.locator('dialog[open] button[type=submit]').click()
    await page.getByText(t('newKeyTitle')).waitFor()
    return page.locator('main code').first().innerText()
  },
  expected: (value, key) => value === key.trim(),
  button: (page) => page.getByRole('button', { name: t('copy'), exact: true }),
})

await browser.close()
console.log(`${engine}: ${failed ? `${failed} copy checks failed` : 'every copy works over plain HTTP'}`)
process.exit(failed ? 1 : 0)
