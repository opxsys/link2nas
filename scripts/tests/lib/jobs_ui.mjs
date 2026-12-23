// Started by ../run_jobs_ui_test.sh against its throwaway instance.
import { appendFileSync, readFileSync } from 'node:fs'
import pw from '../e2e/node_modules/playwright-core/index.js'
import { scenarios } from './jobs_ui_scenarios.mjs'
import { dashboardScenarios, measureDashboard } from './jobs_ui_dashboard.mjs'
import { measureLoad } from './jobs_ui_load.mjs'
import { updateScenarios } from './jobs_ui_update.mjs'
import { measurePolling, pollingScenarios, soak } from './jobs_ui_polling.mjs'

const { BASE_URL, BENCH_WORK, BENCH_STATE, BENCH_RESULTS, UI_OUT, UI_STEPS } = process.env
if (!BENCH_WORK || !/^http:\/\/127\.0\.0\.1:(?!5000$)\d+$/.test(BASE_URL ?? '')) {
  console.error('[KO] Start this with scripts/tests/run_jobs_ui_test.sh')
  process.exit(2)
}
const state = JSON.parse(readFileSync(BENCH_STATE))
const browser = await pw.chromium.launch()
const record = (values) => {
  appendFileSync(BENCH_RESULTS, `${JSON.stringify(values)}\n`)
  console.log(JSON.stringify(values))
}

async function api(token, path, method = 'GET', body) {
  const response = await fetch(BASE_URL + path, {
    method, headers: { 'X-Api-Key': token, 'Content-Type': 'application/json', Connection: 'close' },
    body: body && JSON.stringify(body),
  })
  if (!response.ok) throw new Error(`${method} ${path}: ${response.status}`)
  return response.status === 204 ? null : response.json()
}

const errors = []
async function open(token, path = '/jobs', viewport = { width: 1600, height: 900 }, { timezoneId, fixedTime } = {}) {
  const context = await browser.newContext({ viewport, locale: 'en-US', timezoneId })
  context.setDefaultTimeout(60000)
  await context.addInitScript((t) => {
    localStorage.setItem('link2nas_token', t)
    // When the first row appears, timed in the page: polling from outside is too coarse.
    new MutationObserver((_, observer) => {
      if (!document.querySelector('tbody tr')) return
      window.__rows = Math.round(performance.now())
      observer.disconnect()
    }).observe(document, { childList: true, subtree: true })
  }, token)
  const page = await context.newPage()
  if (fixedTime) await page.clock.setFixedTime(fixedTime) // dates only: timers keep running
  page.on('pageerror', (e) => errors.push(e.message))
  await page.goto(BASE_URL + path)
  await page.waitForSelector('tbody tr')
  return { context, page }
}

/** Milliseconds from an action until the page satisfies a condition, seen from inside. */
async function timed(page, action, argument, condition) {
  await page.evaluate(([a, arg, c]) => {
    window.__done = new Promise((done) => {
      const holds = new Function('arg', `return (${c})`)
      const start = performance.now()
      new Function('arg', a)(arg)
      const check = () => (holds(arg)
        ? requestAnimationFrame(() => setTimeout(() => done(Math.round(performance.now() - start))))
        : requestAnimationFrame(check))
      requestAnimationFrame(check)
    })
  }, [action, argument, condition])
  return page.evaluate(() => window.__done)
}

const TYPE = `const input = document.querySelector('input[type=search]')
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, arg)
  input.dispatchEvent(new Event('input', { bubbles: true }))`
const median = (values) => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)]

/** An interface that cannot take this many jobs is a result, not a reason to stop. */
async function measure(size, token) {
  const partial = {}
  try {
    await measureOnce(size, token, partial)
  } catch (e) {
    record({ phase: 'ui', size: Number(size), ...partial, failed: e.message.split('\n')[0].slice(0, 120) })
  }
}

async function measureOnce(size, token, partial) {
  const samples = { ready: [], search: [], select: [], page: [] }
  let dom, heap, rows
  for (let run = 0; run < 5; run++) {
    const { context, page } = await open(token)
    samples.ready.push(await page.evaluate(() => window.__rows))
    Object.assign(partial, { ready_ms: samples.ready[0] })
    const cdp = await context.newCDPSession(page)
    await cdp.send('Performance.enable')
    await cdp.send('HeapProfiler.collectGarbage')
    const metrics = Object.fromEntries((await cdp.send('Performance.getMetrics')).metrics.map((m) => [m.name, m.value]))
    heap = Math.round(metrics.JSHeapUsedSize / 1048576)
    dom = await page.evaluate(() => document.getElementsByTagName('*').length)
    rows = await page.locator('tbody tr').count()
    Object.assign(partial, { rows, dom_nodes: dom, heap_mb: heap })
    samples.select.push(await timed(page, "document.querySelector('tbody tr').click()", null,
      `document.querySelector('[aria-label="Close"]') !== null`))
    await page.click('[aria-label="Close"]')
    const next = page.getByRole('button', { name: 'Next page' })
    if (await next.count() && await next.isEnabled()) {
      const first = await page.locator('tbody tr').first().innerText()
      samples.page.push(await timed(page, `document.querySelector('[aria-label="Next page"]').click()`, first,
        `document.querySelector('tbody tr').innerText !== arg`))
    }
    // A name held by exactly one job of every size.
    samples.search.push(await timed(page, TYPE, 'Release.00007.',
      `document.querySelectorAll('tbody tr').length === 1 && document.querySelector('tbody').innerText.includes(arg)`))
    await context.close()
  }
  record({
    phase: 'ui', size: Number(size), rows, dom_nodes: dom, heap_mb: heap,
    ready_ms: median(samples.ready), search_ms: median(samples.search), select_ms: median(samples.select),
    page_ms: samples.page.length ? median(samples.page) : null,
  })
}

async function screenshots(token) {
  for (const [theme, name] of [['light', 'light'], ['night', 'dark']]) {
    await api(token, '/api/v2/me', 'PATCH', { ui_theme: theme })
    for (const [suffix, viewport] of [['', { width: 1600, height: 900 }], ['-mobile', { width: 390, height: 844 }]]) {
      const { context, page } = await open(token, '/jobs', viewport)
      await page.waitForTimeout(500)
      if (!suffix) {
        await page.locator('tbody tr').nth(2).click()
        await page.waitForSelector('[aria-label="Close"]')
        await page.waitForTimeout(300)
      }
      await page.screenshot({ path: `${UI_OUT}/jobs-${name}${suffix}.png` })
      await context.close()
    }
  }
  await api(token, '/api/v2/me', 'PATCH', { ui_theme: 'auto' })
}

let failed = 0
const steps = UI_STEPS.split(' ')
if (steps.includes('measure')) {
  for (const [size, user] of Object.entries(state)) await measure(size, user.token)
  await screenshots((state['1000'] ?? Object.values(state)[0]).token)
}
if (steps.includes('dashboard')) {
  for (const [size, user] of Object.entries(state)) await measureDashboard({ size, token: user.token, open, record })
}
if (steps.includes('loadmeasure')) {
  await measureLoad({ browser, base: BASE_URL, token: (state['1000'] ?? Object.values(state)[0]).token, record })
}
if (steps.includes('pollmeasure')) await measurePolling({ state, open, record })
if (steps.includes('soak')) await soak({ state, open, record })
if (steps.some((step) => ['scenarios', 'polling', 'update'].includes(step))) {
  // The polling ones come last: they change what the accounts hold.
  const all = [
    ...(steps.includes('scenarios') ? [...scenarios({ state, open, api }), ...dashboardScenarios({ state, open, api })] : []),
    ...(steps.includes('scenarios') || steps.includes('update')
      ? updateScenarios({ state, open, browser, base: BASE_URL }) : []),
    ...(steps.includes('scenarios') || steps.includes('polling') ? pollingScenarios({ state, open, api }) : []),
  ]
  for (const [name, scenario] of all) {
    try {
      await scenario()
      console.log('OK   ', name)
    } catch (e) {
      failed++
      console.log('FAIL ', name, '-', (process.env.UI_VERBOSE ? e.message.slice(0, 2500) : e.message.split('\n').slice(0, 3).join(' ').slice(0, 300)))
    }
  }
}
for (const error of new Set(errors)) console.log('JS error:', error.slice(0, 160))
await browser.close()
console.log(`[INFO] ${failed} scenarios failed, ${errors.length} JavaScript errors`)
process.exit(failed === 0 && errors.length === 0 ? 0 : 1)
