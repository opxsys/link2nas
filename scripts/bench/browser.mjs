// Frontend cost alone: job lists are served from the files captured by inproc.py.
import { appendFileSync, readFileSync } from 'node:fs'
import pw from '../tests/e2e/node_modules/playwright-core/index.js'

const { BASE_URL, BENCH_WORK, BENCH_STATE, BENCH_RESULTS } = process.env
if (!BENCH_WORK || !/^http:\/\/127\.0\.0\.1:(?!5000$)\d+$/.test(BASE_URL ?? '')) {
  console.error('[KO] Start the benchmarks with scripts/bench/run.sh')
  process.exit(2)
}
const record = (values) => {
  const line = JSON.stringify({ phase: 'browser', ...values })
  appendFileSync(BENCH_RESULTS, `${line}\n`)
  console.log(line)
}
const state = JSON.parse(readFileSync(BENCH_STATE))
const browser = await pw.chromium.launch()
const metrics = async (cdp) =>
  Object.fromEntries((await cdp.send('Performance.getMetrics')).metrics.map((m) => [m.name, m.value]))

async function measure(size, view, token) {
  const body = readFileSync(`${BENCH_WORK}/list${size}.json`)
  const context = await browser.newContext({ viewport: { width: 1600, height: 900 } })
  await context.addInitScript((t) => {
    localStorage.setItem('link2nas_token', t)
    window.__long = []
    new PerformanceObserver((l) => l.getEntries().forEach((e) => window.__long.push(e.duration)))
      .observe({ type: 'longtask', buffered: true })
  }, token)
  const page = await context.newPage()
  page.setDefaultTimeout(180000)
  let lists = 0
  await page.route((u) => u.pathname === '/api/v2/jobs', (r) => {
    lists++
    return r.fulfill({ contentType: 'application/json', body })
  })
  const cdp = await context.newCDPSession(page)
  await cdp.send('Performance.enable')
  const start = Date.now()
  await page.goto(`${BASE_URL}/${view}`)
  if (view === 'jobs') {
    await page.waitForFunction((n) => document.querySelectorAll('tbody tr').length === n, Number(size), { polling: 100 })
  } else {
    await page.waitForFunction(() => document.body.innerText.includes('Example.Release'), null, { polling: 100 })
  }
  await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))))
  const ready = Date.now() - start
  const before = await metrics(cdp)
  const seen = lists
  await page.evaluate(() => { window.__long = [] })
  await page.waitForTimeout(20500)
  const after = await metrics(cdp)
  const polls = lists - seen
  const long = await page.evaluate(() => window.__long)
  const perPoll = (name) => (polls ? Math.round(((after[name] - before[name]) / polls) * 1000) : null)
  const values = {
    size: Number(size), view, ready_ms: ready, dom_nodes: after.Nodes,
    heap_mb: Math.round(after.JSHeapUsedSize / 1048576), polls_in_20s: polls,
    cpu_ms_per_poll: perPoll('TaskDuration'), script_ms_per_poll: perPoll('ScriptDuration'),
    longest_task_ms: Math.round(Math.max(0, ...long)),
  }
  if (view === 'jobs') {
    values.keystroke_ms = await page.evaluate(() => new Promise((done) => {
      const input = document.querySelector('input[type=search]')
      const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set
      const t = performance.now()
      set.call(input, 'E')
      input.dispatchEvent(new Event('input', { bubbles: true }))
      requestAnimationFrame(() => setTimeout(() => done(Math.round(performance.now() - t))))
    }))
    values.select_ms = await page.evaluate(() => new Promise((done) => {
      const t = performance.now()
      document.querySelector('tbody tr').click()
      requestAnimationFrame(() => setTimeout(() => done(Math.round(performance.now() - t))))
    }))
  }
  record(values)
  await context.close()
}

for (const [size, user] of Object.entries(state)) {
  for (const view of ['jobs', 'dashboard']) await measure(size, view, user.token)
}

const page = await (await browser.newContext()).newPage()
const assets = []
page.on('response', async (r) => {
  if (!r.url().includes('/assets/')) return
  assets.push({
    name: r.url().split('/').pop(), bytes: (await r.body()).length,
    encoding: r.headers()['content-encoding'] ?? null, cache: r.headers()['cache-control'] ?? null,
  })
})
await page.goto(`${BASE_URL}/login`, { waitUntil: 'networkidle' })
const fcp = await page.evaluate(() => performance.getEntriesByName('first-contentful-paint')[0]?.startTime)
record({ view: 'login', fcp_ms: Math.round(fcp), assets })
await browser.close()
