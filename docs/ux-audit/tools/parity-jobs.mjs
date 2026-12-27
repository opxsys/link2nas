// Jobs parity with beta.10 (PARITE.md): the same made-up jobs are served to both
// versions, every button of the detail and of its tabs is clicked, and what each
// version would send, copy or link to is compared. Writes are answered here, so
// no job changes. Labels and layout are free to differ.
//   node parity-jobs.mjs <env of the new version> <env of beta.10> [engine]
import { api, launch, openSession, readEnv, signIn } from './session.mjs'
import { scenarios, listPage } from './parity-jobs-data.mjs'

const [newEnv, oldEnv, engine = 'chromium'] = process.argv.slice(2)
const browser = await launch(engine)

const CLIPBOARD = () => {
  window.__copied = []
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true, value: { writeText: async (text) => { window.__copied.push(text) } },
  })
}

async function prepare(env, token, jobs) {
  const session = await openSession(browser, env, { token })
  const { page } = session
  const sent = []
  await page.addInitScript(CLIPBOARD)
  await page.route(/\/api\/v2\/jobs(\/|\?|$)/, async (route) => {
    const request = route.request()
    const path = new URL(request.url()).pathname
    const id = path.split('/')[4]
    if (request.method() !== 'GET') {
      const body = request.postData()
      sent.push(`${request.method()} ${path.replace(id, ':id')}${body ? ` ${body}` : ''}`)
      const job = jobs.find((item) => item.id === id) ?? jobs[0]
      return route.fulfill({ json: path.endsWith('clone-with-provider') ? { job, reused: false } : job })
    }
    if (id === 'page') return route.fulfill({ json: listPage(jobs) })
    const job = jobs.find((item) => item.id === id)
    return job && path.split('/').length === 5 ? route.fulfill({ json: job }) : route.continue()
  })
  return { ...session, sent, base: env.BASE_URL }
}

/** Visible buttons and links, named: what a person could press. */
const controls = (page) => page.evaluate(() => [...document.querySelectorAll('button, a[href]')]
  .map((el, index) => ({ el, index }))
  .filter(({ el }) => el.getClientRects().length && !el.hasAttribute('aria-selected') && !el.disabled)
  .map(({ el, index }) => ({
    index,
    href: el.tagName === 'A' ? el.getAttribute('href') : null,
    name: (el.getAttribute('aria-label') || el.textContent || el.title || '').replace(/\s+/g, ' ').trim(),
  })))

/** Those of `after` that `before` did not have, counting repeats. */
function added(before, after) {
  const seen = new Map()
  for (const item of before) seen.set(item.name, (seen.get(item.name) ?? 0) + 1)
  return after.filter((item) => {
    const left = seen.get(item.name) ?? 0
    if (left) seen.set(item.name, left - 1)
    return !left
  })
}

// The tabs of the detail: beta.10 gives them no role, both mark the selected one.
const TABS = 'button[aria-selected]'

const press = (page, control) => page.locator('button, a[href]').nth(control.index).click({ timeout: 4000 })

async function open(session, job, tab) {
  const { page } = session
  // Not session.goto: waiting for the network to fall silent triples the run.
  await page.goto(`${session.base}/jobs`)
  await page.getByText(job.name, { exact: true }).first().waitFor({ timeout: 8000 })
  await page.waitForTimeout(350)
  await page.evaluate(() => { window.__copied = [] })
  const before = await controls(page)
  await page.getByText(job.name, { exact: true }).first().click()
  await page.locator(TABS).first().waitFor({ timeout: 5000 })
  if (tab) await page.locator(TABS).nth(tab).click()
  await page.waitForTimeout(250)
  return before
}

async function effects(session) {
  await session.page.waitForTimeout(220)
  const copied = await session.page.evaluate(() => window.__copied.splice(0))
  return [...session.sent.splice(0), ...copied.map((text) => `COPY ${JSON.stringify(text)}`)]
}

/** Everything one job offers, through its tabs and the choices they open. */
async function crawl(session, job) {
  const { page } = session
  const found = new Set()
  await open(session, job, 0)
  const tabs = await page.locator(TABS).count()
  for (let tab = 0; tab < tabs; tab += 1) {
    const before = await open(session, job, tab)
    const here = added(before, await controls(page))
    for (let i = 0; i < here.length; i += 1) {
      if (here[i].href) { found.add(`LINK ${here[i].href}`); continue }
      if (/^(fermer|close)/i.test(here[i].name)) continue
      const reach = async () => {
        const rows = await open(session, job, tab)
        session.sent.splice(0)
        const all = await controls(page)
        await press(page, added(rows, all)[i])
        return all
      }
      try {
        const shown = await reach()
        const direct = await effects(session)
        direct.forEach((entry) => found.add(entry))
        if (direct.length) continue
        // Nothing yet: a choice or a confirmation may have opened.
        const choices = added(shown, await controls(page))
        for (let k = 0; k < choices.length; k += 1) {
          if (choices[k].href) { found.add(`LINK ${choices[k].href}`); continue }
          const again = await reach()
          await page.waitForTimeout(150)
          await press(page, added(again, await controls(page))[k])
          ;(await effects(session)).forEach((entry) => found.add(entry))
        }
      } catch (error) {
        found.add(`ERROR ${here[i].name}: ${error.message.split('\n')[0]}`)
      }
    }
  }
  return found
}

const results = {}
// The two versions are read side by side: separate instances, nothing shared.
await Promise.all([['old', oldEnv], ['new', newEnv]].map(async ([version, file]) => {
  const env = readEnv(file)
  const token = await signIn(env)
  const sample = await api(env, 'GET', '/api/v2/jobs/page?per_page=25', token)
  const template = await api(env, 'GET', `/api/v2/jobs/${sample.items[0].id}`, token)
  const jobs = scenarios(template)
  const session = await prepare(env, token, jobs)
  results[version] = {}
  for (const job of jobs) {
    results[version][job.name] = await crawl(session, job)
    console.error(`${version}: ${job.name}: ${JSON.stringify([...results[version][job.name]].sort())}`)
  }
  if (session.errors.length) console.log(`${version}: script errors: ${[...new Set(session.errors)].slice(0, 3)}`)
  await session.close()
}))
await browser.close()

let different = 0
let total = 0
for (const name of Object.keys(results.old).sort()) {
  const before = results.old[name]
  const after = results.new[name]
  const lost = [...before].filter((entry) => !after.has(entry))
  const gained = [...after].filter((entry) => !before.has(entry))
  total += before.size
  if (lost.length || gained.length) different += 1
  console.log(lost.length || gained.length ? 'DIFF' : 'SAME', name, `(${before.size} / ${after.size})`)
  lost.forEach((entry) => console.log('   beta.10 only:', entry.slice(0, 200)))
  gained.forEach((entry) => console.log('   new only:    ', entry.slice(0, 200)))
}
console.log(`${engine}: ${Object.keys(results.old).length - different}/${Object.keys(results.old).length} jobs offer the same, ${total} effects compared`)
process.exit(different ? 1 : 0)
