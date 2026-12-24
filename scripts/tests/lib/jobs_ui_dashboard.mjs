// The Dashboard: scenarios, and its cost on load and on each refresh.
import assert from 'node:assert/strict'

// Keep in step with DAYS in dashboard_seed.py. Noon UTC+offset falls inside each day.
const DAYS = [
  ['Europe/Paris', '2026-03-29T10:00:00Z'], ['Europe/Paris', '2026-10-25T11:00:00Z'],
  ['America/Santiago', '2026-09-06T15:00:00Z'], ['America/Havana', '2026-11-01T17:00:00Z'],
  ['Asia/Kolkata', '2026-01-01T06:30:00Z'], ['Pacific/Kiritimati', '2026-12-30T22:00:00Z'],
]
const CARDS = ['Active Jobs', 'Waiting', 'Completed Today', 'Failed Today']

const card = (page, label) => page.getByText(label, { exact: true }).locator('xpath=..').locator('p').nth(1)
const names = (page) => page.locator('tbody tr td:first-child').allInnerTexts()

async function cards(page) {
  await page.waitForSelector('tbody tr')
  const values = {}
  for (const label of CARDS) values[label] = Number(await card(page, label).innerText())
  return values
}

/** The code the Dashboard ran on the whole list, run here as it was. */
const previous = (page) => page.evaluate(async () => {
  const response = await fetch('/api/v2/jobs', { headers: { 'X-Api-Key': localStorage.getItem('link2nas_token') } })
  const jobs = await response.json()
  const isToday = (dateStr) => {
    if (!dateStr) return false
    const d = new Date(dateStr)
    const now = new Date()
    return d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate()
  }
  return {
    'Completed Today': jobs.filter((j) => isToday(j.completed_at)).length,
    'Failed Today': jobs.filter((j) => j.status === 'failed' && isToday(j.updated_at)).length,
    recent: [...jobs].sort((a, b) => new Date(b.updated_at).getTime() - new Date(a.updated_at).getTime())
      .slice(0, 10).map((j) => j.filename || j.source_value || j.source_type || j.id),
  }
})

export async function measureDashboard({ size, token, open, record }) {
  const samples = []
  for (let run = 0; run < 2; run++) {
    const first = await open(token, '/dashboard')
    samples.push(await first.page.evaluate(() => window.__rows))
    await first.context.close()
  }
  const { context, page } = await open(token, '/dashboard')
  try {
    samples.push(await page.evaluate(() => window.__rows))
    const ready = [...samples].sort((a, b) => a - b)[1]
    const cdp = await context.newCDPSession(page)
    await cdp.send('Performance.enable')
    await cdp.send('HeapProfiler.collectGarbage')
    const metrics = async () =>
      Object.fromEntries((await cdp.send('Performance.getMetrics')).metrics.map((m) => [m.name, m.value]))
    const before = await metrics()
    const values = await cards(page)
    const dom = await page.evaluate(() => document.getElementsByTagName('*').length)
    const calls = []
    let refused = 0
    page.on('requestfailed', () => refused++)
    page.on('response', async (r) => {
      if (r.status() >= 400) refused++
      const path = new URL(r.url()).pathname
      if (path.startsWith('/api/')) calls.push({ path, bytes: (await r.body().catch(() => Buffer.alloc(0))).length })
    })
    await page.waitForTimeout(20500)
    const after = await metrics()
    const polls = calls.filter((c) => c.path === '/api/v2/system/control-center').length
    record({
      phase: 'dashboard', size: Number(size), ready_ms: ready, ready_samples: samples, refused, dom_nodes: dom,
      heap_mb: Math.round(before.JSHeapUsedSize / 1048576), polls,
      cpu_ms_per_poll: polls ? Math.round(((after.TaskDuration - before.TaskDuration) / polls) * 1000) : null,
      bytes_per_poll: polls ? Math.round(calls.reduce((sum, c) => sum + c.bytes, 0) / polls) : null,
      cards: values,
    })
  } finally {
    await context.close()
  }
}

export function dashboardScenarios({ state, open, api }) {
  const list = []
  for (const [size, user] of Object.entries(state)) {
    list.push([`dashboard ${size}: never the whole list, on load and on refresh`, async () => {
      const { context, page } = await open(user.token, '/dashboard')
      const calls = []
      page.on('request', (r) => calls.push(new URL(r.url()).pathname))
      await page.reload()
      await page.waitForSelector('tbody tr')
      await page.waitForTimeout(11000)
      assert.equal(calls.filter((c) => c === '/api/v2/jobs').length, 0, 'the full list was requested')
      assert.ok(calls.filter((c) => c === '/api/v2/jobs/day-counts').length >= 2)
      assert.equal((await names(page)).length, 10)
      await context.close()
    }])
  }

  list.push(['dashboard: same counters and recent jobs as before, in six days and zones', async () => {
    const { token } = state['1000']
    let counted = 0
    for (const [timezoneId, noon] of DAYS) {
      const { context, page } = await open(token, '/dashboard', undefined,
        { timezoneId, fixedTime: new Date(noon) })
      const { recent, ...expected } = await previous(page)
      const shown = await cards(page)
      const day = `${timezoneId} ${noon.slice(0, 10)}`
      for (const label of Object.keys(expected)) assert.equal(shown[label], expected[label], `${day} ${label}`)
      assert.ok(expected['Completed Today'] >= 3, `${day}: nothing to count`)
      assert.deepEqual(await names(page), recent, `${day}: recent jobs\nshown ${JSON.stringify(await names(page))}\nbefore ${JSON.stringify(recent)}`)
      counted++
      await context.close()
    }
    assert.equal(counted, DAYS.length)
  }])

  list.push(['dashboard: a magnet from another tab refreshes at once', async () => {
    const { token } = state['100']
    const { context, page } = await open(token, '/dashboard')
    const me = await api(token, '/api/v2/me')
    const refreshed = page.waitForRequest((r) => r.url().includes('/day-counts'), { timeout: 2000 })
    await page.evaluate((userId) => {
      new BroadcastChannel('link2nas-magnet').postMessage({ type: 'magnet-job', userId, jobId: 'x' })
    }, me.id)
    await refreshed
    await context.close()
  }])

  list.push(['keyboard: Enter opens the details, Escape goes back to the row', async () => {
    const { token } = state['1000']
    const { context, page } = await open(token, '/jobs')
    const row = page.locator('tbody tr').nth(1).getByRole('button')
    await row.focus()
    await page.keyboard.press('Enter')
    await page.getByRole('button', { name: 'Close', exact: true }).waitFor({ timeout: 8000 })
    assert.equal(await page.evaluate(() => document.activeElement.getAttribute('tabindex')), '-1')
    await page.keyboard.press('Escape')
    await page.getByRole('button', { name: 'Close', exact: true }).waitFor({ state: 'detached', timeout: 8000 })
    assert.ok(await row.evaluate((el) => el === document.activeElement), 'focus did not return to the row')
    await page.keyboard.press('Space')
    await page.getByRole('button', { name: 'Close', exact: true }).waitFor({ timeout: 8000 })
    await context.close()
  }])

  list.push(['a magnet does not disturb a search being typed', async () => {
    const { token, job } = state['1000']
    const { context, page } = await open(token, '/jobs')
    const me = await api(token, '/api/v2/me')
    await page.getByRole('searchbox').focus()
    await page.keyboard.type('Relea')
    await page.evaluate(([userId, jobId]) => {
      new BroadcastChannel('link2nas-magnet').postMessage({ type: 'magnet-job', userId, jobId })
    }, [me.id, job])
    await page.waitForTimeout(1500)
    assert.equal(await page.getByRole('button', { name: 'Close', exact: true }).count(), 0)
    assert.equal(await page.getByRole('searchbox').inputValue(), 'Relea')
    await context.close()
  }])
  return list
}
