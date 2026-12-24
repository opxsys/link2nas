// Polling: its pace, what stops it, what it renders, and what it costs.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const HELPER = fileURLToPath(new URL('./set_activity.py', import.meta.url))
const setActivity = (user, value) => execFileSync(process.env.PYTHON, [HELPER, user, value],
  { env: { ...process.env, PYTHONPATH: `${process.env.PYTHONPATH}:${process.env.BENCH}` } })

const SESSIONS = fileURLToPath(new URL('./session_token.py', import.meta.url))
const session = (...args) => execFileSync(process.env.PYTHON, [SESSIONS, ...args],
  { env: { ...process.env, PYTHONPATH: `${process.env.PYTHONPATH}:${process.env.BENCH}` } }).toString().trim()

const POLLED = { '/jobs': '/api/v2/jobs/page', '/dashboard': '/api/v2/system/control-center' }
const sleep = (ms) => new Promise((done) => setTimeout(done, ms))

/** Headless tabs are never hidden by themselves: say so to the page, as a browser would. */
const setHidden = (page, hidden) => page.evaluate((value) => {
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => (value ? 'hidden' : 'visible') })
  document.dispatchEvent(new Event('visibilitychange'))
}, hidden)

/** Every API request of a page, with how many of the polled one are in flight. */
function watch(page, path = '/jobs') {
  const seen = { calls: [], inFlight: 0, mostInFlight: 0 }
  const polled = (r) => new URL(r.url()).pathname === POLLED[path]
  page.on('request', (r) => {
    const { pathname } = new URL(r.url())
    if (!pathname.startsWith('/api/')) return
    seen.calls.push({ path: pathname, at: Date.now() })
    if (polled(r)) seen.mostInFlight = Math.max(seen.mostInFlight, ++seen.inFlight)
  })
  const over = (r) => { if (polled(r)) seen.inFlight-- }
  page.on('requestfinished', over)
  page.on('requestfailed', over)
  seen.count = () => seen.calls.filter((c) => c.path === POLLED[path]).length
  return seen
}

export function pollingScenarios({ state, open, api }) {
  const { token, user } = state['100']
  const list = []
  const scenario = (name, activity, run, path = '/jobs') => list.push([`polling ${path}: ${name}`, async () => {
    setActivity(user, activity)
    const { context, page } = await open(token, path)
    try {
      await run({ context, page, seen: watch(page, path) })
    } finally {
      await context.close()
    }
  }])

  for (const path of ['/jobs', '/dashboard']) {
    scenario('every 5 s while a job moves', 'busy', async ({ seen }) => {
      await sleep(21_000)
      assert.ok(seen.count() >= 3 && seen.count() <= 5, `${seen.count()} polls in 21 s`)
    }, path)
    scenario('every 30 s at rest, whatever the page shows', 'rest', async ({ seen }) => {
      await sleep(41_000)
      assert.equal(seen.count(), 1, `${seen.count()} polls in 41 s`)
    }, path)
    scenario('nothing while hidden, at once on return', 'busy', async ({ page, seen }) => {
      await setHidden(page, true)
      await sleep(500)
      const before = seen.calls.length
      await sleep(16_000)
      assert.equal(seen.calls.length, before, 'requests while hidden')
      const start = Date.now()
      const back = page.waitForRequest((r) => r.url().includes(POLLED[path]), { timeout: 2000 })
      await setHidden(page, false)
      await back
      assert.ok(Date.now() - start < 1000)
    }, path)
  }

  scenario('speeds up within 30 s once a job starts, and the row follows', 'rest', async ({ page, seen }) => {
    setActivity(user, 'busy')
    await page.locator('tbody tr').filter({ hasText: /downloading/i }).first().waitFor({ timeout: 35_000 })
    const count = seen.count()
    await sleep(11_000)
    assert.ok(seen.count() - count >= 2, 'still at the slow pace')
  })

  list.push(['session: polling keeps it open for nobody, a gesture does, idle tabs all leave', async () => {
    setActivity(user, 'busy')
    const own = session('new', user)
    const { context, page } = await open(own, '/jobs')
    try {
      const other = await context.newPage()
      await other.goto(new URL('/dashboard', page.url()).href)
      await page.locator('tbody tr').first().waitFor()
      session('age', own, '29')
      await sleep(12_000)
      assert.ok(Number(session('state', own).split(' ')[1]) >= 29 * 60, 'polling extended the session')
      // A long entry: typing alone keeps the session, and what is typed stays.
      const search = page.locator('input[type="search"], input[placeholder]').first()
      await search.click()
      await search.pressSequentially('abc', { delay: 200 })
      await sleep(2000)
      assert.ok(Number(session('state', own).split(' ')[1]) < 60, 'typing did not extend the session')
      assert.equal(await search.inputValue(), 'abc')
      session('age', own, '31')
      for (const tab of [page, other]) await tab.waitForURL('**/login', { timeout: 40_000 })
      assert.equal(session('state', own), 'closed')
    } finally {
      await context.close()
    }
  }])

  list.push(['session: expired while hidden, signed out on return', async () => {
    const own = session('new', user)
    const { context, page } = await open(own, '/jobs')
    try {
      await page.locator('tbody tr').first().waitFor()
      await setHidden(page, true)
      session('age', own, '31')
      await setHidden(page, false)
      await page.waitForURL('**/login', { timeout: 10_000 })
    } finally {
      await context.close()
    }
  }])

  scenario('one request at a time when the server is slow', 'busy', async ({ page, seen }) => {
    await page.route('**/api/v2/jobs/page*', async (route) => { await sleep(8000); await route.continue() })
    await sleep(30_000)
    assert.equal(seen.mostInFlight, 1)
    assert.ok(seen.count() >= 2)
    await page.unrouteAll({ behavior: 'ignoreErrors' })
  })

  for (const [name, path] of [['/jobs', '/jobs'], ['/dashboard', '/dashboard']]) {
    scenario('a lost network keeps the rows, slows down, and resumes at once', 'busy', async ({ context, page, seen }) => {
      const rows = await page.locator('tbody tr').count()
      await context.setOffline(true)
      await sleep(33_000) // attempts after 5, 10 and 20 s
      const attempts = seen.count()
      assert.ok(attempts >= 2 && attempts <= 4, `${attempts} attempts in 33 s offline`)
      assert.equal(await page.locator('tbody tr').count(), rows)
      const back = page.waitForResponse((r) => r.url().includes(POLLED[path]) && r.ok(), { timeout: 3000 })
      await context.setOffline(false)
      await back
    }, path)
  }

  scenario('HTTP errors keep the rows and the session, then recover', 'busy', async ({ page, seen }) => {
    const rows = await page.locator('tbody tr').count()
    await page.route('**/api/v2/jobs/page*', (route) => route.fulfill({ status: 503, body: '{}' }))
    await sleep(22_000)
    assert.ok(seen.count() <= 3, `${seen.count()} attempts in 22 s of errors`)
    assert.equal(await page.locator('tbody tr').count(), rows)
    assert.ok(page.url().includes('/jobs'))
    await page.unroute('**/api/v2/jobs/page*')
    await page.waitForResponse((r) => r.url().includes('/jobs/page') && r.ok(), { timeout: 30_000 })
  })

  scenario('an expired session leads to sign-in and stops everything', 'busy', async ({ page, seen }) => {
    await page.route('**/api/v2/**', (route) => route.fulfill({ status: 401, body: '{}', contentType: 'application/json' }))
    await page.waitForURL('**/login', { timeout: 10_000 })
    await sleep(1000)
    const count = seen.count()
    await sleep(12_000)
    assert.equal(seen.count(), count)
  })

  scenario('two tabs: the hidden one is silent, a magnet still refreshes the visible one', 'rest', async ({ context, page }) => {
    const other = await context.newPage()
    await other.goto(new URL('/dashboard', page.url()).href)
    await other.waitForSelector('tbody tr')
    await setHidden(other, true)
    const silent = watch(other, '/dashboard')
    const me = await api(token, '/api/v2/me')
    const refreshed = page.waitForRequest((r) => r.url().includes('/jobs/page'), { timeout: 2000 })
    await other.evaluate((userId) => {
      new BroadcastChannel('link2nas-magnet').postMessage({ type: 'magnet-job', userId, jobId: 'x' })
    }, me.id)
    await refreshed
    await sleep(1000)
    assert.ok(silent.calls.filter((c) => c.path === POLLED['/dashboard']).length <= 1, 'the hidden tab polled')
  })

  scenario('scroll, focus and selection survive the polls', 'busy', async ({ page, seen }) => {
    const row = page.locator('tbody tr').nth(30).getByRole('button')
    await row.click()
    await page.getByRole('button', { name: 'Close', exact: true }).waitFor()
    await row.focus()
    const where = () => page.evaluate(() => [window.scrollY, document.querySelector('main')?.scrollTop ?? 0,
      document.activeElement?.textContent, document.querySelector('tr[aria-selected=true]')?.textContent])
    const before = await where()
    await sleep(16_000)
    assert.ok(seen.count() >= 2)
    assert.deepEqual(await where(), before)
  })

  list.push(['polling: another account signed in elsewhere reloads the tab', async () => {
    const { context, page } = await open(token, '/jobs')
    const other = await context.newPage()
    await other.goto(new URL('/jobs', page.url()).href)
    await other.waitForSelector('tbody tr')
    const reloaded = page.waitForEvent('load', { timeout: 10_000 })
    await other.evaluate((t) => localStorage.setItem('link2nas_token', t), state['1000'].token)
    await reloaded
    await context.close()
  }])
  return list
}

// Counts React commits, also in a production build.
const COMMITS = () => {
  window.__commits = 0
  window.__REACT_DEVTOOLS_GLOBAL_HOOK__ = {
    supportsFiber: true, inject: () => 1, onCommitFiberRoot: () => { window.__commits++ },
    onCommitFiberUnmount() {}, onPostCommitFiberRoot() {},
  }
}

async function metrics(cdp) {
  await cdp.send('HeapProfiler.collectGarbage')
  return Object.fromEntries((await cdp.send('Performance.getMetrics')).metrics.map((m) => [m.name, m.value]))
}

async function oneMinute({ open, record, size, token, path, activity }) {
  const { context, page } = await open(token, path)
  await context.addInitScript(COMMITS)
  await page.reload()
  await page.waitForSelector('tbody tr')
  if (activity === 'hidden') await setHidden(page, true)
  await sleep(1500)
  const cdp = await context.newCDPSession(page)
  await cdp.send('Performance.enable')
  const before = await metrics(cdp)
  await page.evaluate(() => {
    window.__commits = 0
    window.__mutations = 0
    new MutationObserver((all) => { window.__mutations += all.length })
      .observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true })
  })
  const seen = watch(page, path)
  await sleep(60_000)
  const after = await metrics(cdp)
  record({
    phase: 'polling', size: Number(size), page: path, activity, requests_per_min: seen.calls.length,
    cpu_ms_per_min: Math.round((after.TaskDuration - before.TaskDuration) * 1000),
    commits_per_min: await page.evaluate(() => window.__commits),
    dom_mutations_per_min: await page.evaluate(() => window.__mutations),
    heap_mb: Math.round(after.JSHeapUsedSize / 1048576),
  })
  await context.close()
}

/** A minute per page and situation, side by side. */
export async function measurePolling({ state, open, record }) {
  for (const [size, { token, user }] of Object.entries(state)) {
    for (const [activity, cases] of [['busy', ['busy', 'hidden']], ['rest', ['rest']]]) {
      setActivity(user, activity)
      await Promise.all(cases.flatMap((value) => ['/jobs', '/dashboard'].map((path) =>
        oneMinute({ open, record, size, token, path, activity: value }))))
    }
  }
}

/** Many visits, then a long stay: heap, nodes, listeners and requests must level off. */
export async function soak({ state, open, record }) {
  const { token, user } = state['1000']
  setActivity(user, 'busy')
  const { context, page } = await open(token, '/jobs')
  const cdp = await context.newCDPSession(page)
  await cdp.send('Performance.enable')
  const seen = watch(page, '/jobs')
  // Inside the page: waitForSelector would keep a handle on every row it saw,
  // and the nodes it holds would look like a leak of the application.
  const visit = (path) => page.evaluate(async (to) => {
    document.querySelector(`a[href="${to}"]`).click()
    while (location.pathname !== to || !document.querySelector('tbody tr')) {
      await new Promise((r) => setTimeout(r, 5))
    }
  }, path)
  const sample = async (step) => {
    await visit('/jobs')
    await page.waitForTimeout(1000)
    const m = await metrics(cdp)
    record({
      phase: 'soak', step, heap_mb: +(m.JSHeapUsedSize / 1048576).toFixed(1), dom_nodes: m.Nodes,
      listeners: m.JSEventListeners,
    })
  }
  for (let round = 1; round <= 200; round++) {
    await visit('/dashboard')
    await visit('/jobs')
    if (round === 10 || round % 50 === 0) await sample(`${round} visits`)
  }
  const start = seen.count()
  const minutes = Number(process.env.UI_SOAK_MINUTES || 6)
  for (let minute = 1; minute <= minutes; minute++) {
    await page.waitForTimeout(60_000)
    if (minute % 2 === 0) await sample(`${minute} min polling`)
  }
  record({ phase: 'soak', step: 'total', polls_per_min: +((seen.count() - start) / minutes).toFixed(1) })
  await context.close()
}
