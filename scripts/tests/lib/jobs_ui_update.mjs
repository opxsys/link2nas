// Routes loaded on demand, and an update of the interface under open tabs.
import assert from 'node:assert/strict'
import { cpSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const PROTECTED = ['/dashboard', '/jobs', '/jobs/new', '/magnet', '/prowlarr', '/announcements',
  '/notifications', '/settings', '/admin', '/maintenance']
const PUBLIC = ['/login', '/magic-login', '/oidc/callback', '/reset-password', '/invite', '/verify-email']
const sleep = (ms) => new Promise((done) => setTimeout(done, ms))

/** The same interface under other file names, as the next release would be. */
function deployNextBuild(dist) {
  const assets = join(dist, 'assets')
  for (const name of readdirSync(assets)) if (/\.(br|gz)$/.test(name)) rmSync(join(assets, name))
  const names = readdirSync(assets)
  const renamed = new Map(names.map((name) => [name, name.replace(/\.(js|css)$/, '2.$1')]))
  for (const file of [join(dist, 'index.html'), ...names.map((name) => join(assets, name))]) {
    let text = readFileSync(file, 'utf8')
    for (const [from, to] of renamed) text = text.replaceAll(from, to)
    writeFileSync(file, text)
  }
  for (const [from, to] of renamed) renameSync(join(assets, from), join(assets, to))
  rmSync(`${join(dist, 'index.html')}.br`, { force: true })
  rmSync(`${join(dist, 'index.html')}.gz`, { force: true })
}

export function updateScenarios({ state, open, browser, base }) {
  const { token } = state['100']
  const dist = join(process.env.APP, 'frontend-next', 'dist')
  const list = []

  const rendered = async (page, where) => {
    await page.waitForFunction(() => document.querySelector('#root')?.innerText.trim().length > 0
      && !document.querySelector('[role=status]')?.textContent.startsWith('Loading'))
    await sleep(300)
    assert.equal(await page.getByText('This page could not be loaded').count(), 0, where)
  }

  list.push(['routes: every address opens directly and after a refresh', async () => {
    for (const [paths, signedIn] of [[PROTECTED, true], [PUBLIC, false]]) {
      const context = await browser.newContext({ locale: 'en-US' })
      if (signedIn) await context.addInitScript((t) => localStorage.setItem('link2nas_token', t), token)
      const page = await context.newPage()
      const errors = []
      page.on('pageerror', (e) => errors.push(e.message))
      for (const path of paths) {
        await page.goto(base + path)
        await rendered(page, path)
        await page.reload()
        await rendered(page, `${path} reloaded`)
        assert.equal(new URL(page.url()).pathname, path)
      }
      assert.deepEqual(errors, [])
      await context.close()
    }
  }])

  list.push(['routes: the landing pages fetch no other page', async () => {
    for (const path of ['/dashboard', '/jobs', '/magnet']) {
      const context = await browser.newContext()
      await context.addInitScript((t) => localStorage.setItem('link2nas_token', t), token)
      const page = await context.newPage()
      const scripts = []
      page.on('request', (r) => { if (r.url().endsWith('.js')) scripts.push(r.url()) })
      await page.goto(base + path)
      await rendered(page, path)
      assert.equal(scripts.length, 2, `${path}: ${scripts.join(' ')}`)
      await context.close()
    }
  }])

  const tab = async (path) => {
    const opened = await open(token, path)
    opened.loads = 0
    opened.page.on('load', () => opened.loads++)
    return opened
  }
  const goTo = async (page, path) => {
    const link = page.locator(`a[href="${path}"]`)
    // The less used pages are behind "Menu".
    if (!(await link.count())) await page.click('button[data-menu]')
    await link.first().click()
  }

  list.push(['update: a lost network says so and never reloads by itself', async () => {
    const one = await tab('/dashboard')
    await one.context.setOffline(true)
    await goTo(one.page, '/settings')
    await one.page.getByText('This page could not be loaded').waitFor()
    await sleep(3000)
    assert.equal(one.loads, 0)
    await one.context.setOffline(false)
    await one.page.getByRole('button', { name: 'Reload' }).click()
    await rendered(one.page, 'after Reload')
    assert.equal(one.loads, 1)
    await one.context.close()
  }])

  list.push(['update: open tabs carry on, and reload once when they need a new page', async () => {
    const saved = `${dist}.saved`
    cpSync(dist, saved, { recursive: true })
    try {
      const first = await tab('/dashboard')
      const second = await tab('/jobs')
      await second.page.getByRole('searchbox').fill('Release')
      deployNextBuild(dist)
      await sleep(6000) // both keep polling with the old files
      assert.equal(first.loads + second.loads, 0)
      assert.equal(await second.page.getByRole('searchbox').inputValue(), 'Release')

      await goTo(first.page, '/settings')
      await first.page.waitForEvent('load')
      await rendered(first.page, 'settings after the update')
      assert.equal(new URL(first.page.url()).pathname, '/settings')
      await sleep(3000)
      assert.equal(first.loads, 1, 'reloaded more than once')
      assert.equal(second.loads, 0, 'the other tab was reloaded')

      await goTo(second.page, '/notifications')
      await second.page.waitForEvent('load')
      await rendered(second.page, 'notifications after the update')
      assert.equal(second.loads, 1)
      await first.context.close()
      await second.context.close()
    } finally {
      rmSync(dist, { recursive: true })
      renameSync(saved, dist)
    }
  }])

  list.push(['update: a page still missing after the reload does not loop', async () => {
    const saved = `${dist}.saved`
    cpSync(dist, saved, { recursive: true })
    try {
      const one = await tab('/dashboard')
      deployNextBuild(dist)
      // Every page asked on demand is lost; the files index.html names still load.
      await one.page.route('**/assets/*.js', (route) => {
        const name = new URL(route.request().url()).pathname.slice(1)
        return readFileSync(join(dist, 'index.html'), 'utf8').includes(name)
          ? route.continue() : route.fulfill({ status: 404 })
      })
      await goTo(one.page, '/settings')
      await one.page.getByText('This page could not be loaded').waitFor({ timeout: 15000 })
      await sleep(5000)
      assert.equal(one.loads, 1, `${one.loads} reloads`)
      await one.context.close()
    } finally {
      rmSync(dist, { recursive: true })
      renameSync(saved, dist)
    }
  }])
  return list
}
