// What the paginated Jobs page must do, on each account size.
import assert from 'node:assert/strict'

export function scenarios({ state, open, api }) {
  const list = []
  const text = (page, value) => page.getByText(value, { exact: true }).waitFor({ timeout: 8000 })
  const rows = (page, count) => page.waitForFunction(
    (n) => document.querySelectorAll('tbody tr').length === n, count, { timeout: 8000 })
  const url = (page, search) => page.waitForURL((u) => u.search === search, { timeout: 8000 })
  const name = (n) => `Example.Release.${String(n).padStart(5, '0')}.1080p.WEB.x264-GRP`
  const number = (n) => n.toLocaleString('en')

  for (const [key, user] of Object.entries(state)) {
    const size = Number(key)
    const pages = Math.ceil(size / 50)

    list.push([`${size}: one page request, pagination, URL, detail on demand`, async () => {
      const { context, page } = await open(user.token)
      const calls = []
      page.on('request', (r) => calls.push(new URL(r.url()).pathname))
      await page.reload()
      await rows(page, 50)
      await text(page, `1–50 of ${number(size)} jobs`)
      await text(page, `Page 1 of ${pages}`)
      assert.equal(calls.filter((c) => c === '/api/v2/jobs').length, 0, 'the full list was requested')
      assert.equal(calls.filter((c) => /^\/api\/v2\/jobs\/[0-9a-f-]{36}$/.test(c)).length, 0)
      await page.getByRole('button', { name: 'Last page' }).click()
      await url(page, `?page=${pages}`)
      await text(page, `${number((pages - 1) * 50 + 1)}–${number(size)} of ${number(size)} jobs`)
      await page.getByRole('button', { name: 'Previous page' }).click()
      await url(page, pages === 2 ? '' : `?page=${pages - 1}`)
      if (pages > 2) { // with two pages, "previous" already landed on the first one
        await page.getByRole('button', { name: 'First page' }).click()
        await url(page, '')
      }
      await page.locator('tbody tr').first().click()
      await page.getByRole('button', { name: 'Close', exact: true }).waitFor({ timeout: 8000 })
      await page.getByRole('button', { name: 'Next page' }).click()
      await url(page, '?page=2')
      await page.getByRole('button', { name: 'Close', exact: true }).waitFor({ timeout: 2000 })
      assert.ok(calls.some((c) => /^\/api\/v2\/jobs\/[0-9a-f-]{36}$/.test(c)))
      await context.close()
    }])

    list.push([`${size}: search, filter, sort and page size survive a reload`, async () => {
      const { context, page } = await open(user.token)
      await page.getByRole('searchbox').fill('release.00007.')
      await rows(page, 1)
      await url(page, '?q=release.00007.')
      await page.getByRole('searchbox').fill('')
      await rows(page, 50)
      const option = page.locator('select[aria-label="Filter by status"] option[value=failed]')
      const failed = Number((await option.innerText()).match(/\(([\d,]+)\)/)[1].replace(/,/g, ''))
      await page.getByLabel('Filter by status').selectOption('failed')
      await url(page, '?status=failed')
      await page.getByText(`of ${number(failed)} job`).waitFor({ timeout: 8000 })
      await page.getByLabel('Filter by status').selectOption('')
      await page.getByRole('button', { name: 'Name', exact: true }).click()
      await url(page, '?sort=name&order=asc')
      await page.locator('tbody tr').first().getByText(name(0)).waitFor({ timeout: 8000 })
      await page.getByLabel('Per page').selectOption('200')
      await rows(page, Math.min(size, 200))
      await page.reload()
      await rows(page, Math.min(size, 200))
      await page.goto(new URL('/jobs', page.url()).href)
      await rows(page, Math.min(size, 200)) // remembered without the URL
      await context.close()
    }])

    list.push([`${size}: a magnet from another tab is shown off page and off filter`, async () => {
      const { context, page } = await open(user.token, '/jobs?q=release.00007.')
      const me = await api(user.token, '/api/v2/me')
      await page.evaluate(([userId, jobId]) => {
        new BroadcastChannel('link2nas-magnet').postMessage({ type: 'magnet-job', userId, jobId })
      }, [me.id, user.job])
      await page.getByRole('button', { name: 'Close', exact: true }).waitFor({ timeout: 8000 })
      await page.getByText(name(size - 1)).first().waitFor({ timeout: 8000 })
      assert.equal(new URL(page.url()).search, '?q=release.00007.')
      await rows(page, 1)
      await context.close()
    }])
  }

  list.push(['deleting the only job of the last page goes back one page', async () => {
    const { token } = state['100']
    await api(token, '/api/v2/jobs', 'POST', {
      source_type: 'magnet', source_value: `magnet:?xt=urn:btih:${'e'.repeat(40)}&dn=ZZZ-added`, auto_start: false,
    })
    const { context, page } = await open(token, '/jobs?sort=name&order=asc&page=3&per_page=50')
    await rows(page, 1)
    await page.locator('tbody tr').first().click()
    await page.getByRole('button', { name: 'Delete', exact: true }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Delete job' }).click()
    await url(page, '?sort=name&order=asc&page=2')
    await rows(page, 50)
    await text(page, '51–100 of 100 jobs')
    await context.close()
  }])

  list.push(['French labels, and no sideways scroll on a phone', async () => {
    const { token } = state['1000']
    await api(token, '/api/v2/me', 'PATCH', { preferred_language: 'fr' })
    try {
      const { context, page } = await open(token, '/jobs', { width: 390, height: 844 })
      await page.getByText('1–50 sur', { exact: false }).waitFor({ timeout: 8000 })
      await page.getByRole('button', { name: 'Page suivante' }).click()
      await page.getByText('Page 2 sur 20').waitFor({ timeout: 8000 })
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
      assert.ok(overflow <= 0, `the page scrolls sideways by ${overflow}px`)
      await context.close()
    } finally {
      await api(token, '/api/v2/me', 'PATCH', { preferred_language: 'en' })
    }
  }])

  return list
}
