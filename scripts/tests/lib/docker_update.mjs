// Real images replaced under an open browser, then Nginx in front. Started by
// ../run_docker_update_test.sh, which builds the images and removes everything.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { brotliDecompressSync, gunzipSync } from 'node:zlib'
import http from 'node:http'
import pw from '../e2e/node_modules/playwright-core/index.js'

const { L2N_TAG: tag, L2N_PORT: port, L2N_PROXY_PORT: proxyPort, L2N_WORK: work, L2N_ENV: envFile } = process.env
const BASE = `http://127.0.0.1:${port}`
const APP = `${tag}-app`
const NET = `${tag}-net`
const docker = (...args) => execFileSync('docker', args, { encoding: 'utf8' }).trim()
const sleep = (ms) => new Promise((done) => setTimeout(done, ms))

/** A GET that leaves the body as sent. */
const raw = (url, accept = 'identity') => new Promise((done, fail) => {
  http.get(url, { headers: { 'Accept-Encoding': accept } }, (res) => {
    const chunks = []
    res.on('data', (c) => chunks.push(c))
    res.on('end', () => done({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }))
  }).on('error', fail)
})
const entry = async () => (await raw(`${BASE}/`)).body.toString().match(/src="(\/assets\/[^"]+\.js)"/)[1]

async function deploy(version) {
  try { docker('rm', '-f', APP) } catch { /* first one */ }
  docker('run', '-d', '--name', APP, '--network', NET, '--network-alias', 'link2nas', '--env-file', envFile,
    '-p', `127.0.0.1:${port}:5000`, '-v', `${tag}-data:/app/data`, `${tag}:${version}`)
  for (let i = 0; i < 120; i++) {
    if (await raw(`${BASE}/health`).then((r) => r.status === 200).catch(() => false)) return sleep(2000)
    await sleep(500)
  }
  throw new Error(`${version} did not start:\n${docker('logs', '--tail', '20', APP)}`)
}

const browser = await pw.chromium.launch()
const context = await browser.newContext({ locale: 'en-US' })
const open = async (path) => {
  const page = await context.newPage()
  page.errors = []
  page.loads = 0
  page.on('pageerror', (e) => page.errors.push(e.message))
  page.on('load', () => page.loads++)
  await page.goto(BASE + path)
  await page.waitForSelector('a[href="/settings"]')
  return page
}
const running = (page) => page.evaluate(() => new URL(document.querySelector('script[type=module]').src).pathname)
const settings = async (page) => {
  await page.locator('a[href="/settings"]').first().click()
  await page.getByRole('heading', { name: 'Settings' }).first().waitFor({ timeout: 20000 })
}
const step = (text) => console.log('OK   ', text)

await deploy('old')
const oldEntry = await entry()
const tabOld = await open('/dashboard')

await deploy('new')
const newEntry = await entry()
assert.notEqual(newEntry, oldEntry)
await settings(tabOld) // the previous interface had everything in one file
assert.equal(await running(tabOld), oldEntry)
await tabOld.reload()
assert.equal(await running(tabOld), newEntry)
step('beta.9 tab keeps working after the update, and gets the new interface on reload')

const asset = await raw(BASE + newEntry, 'gzip, br')
assert.equal(asset.headers['content-encoding'], 'br')
assert.equal(asset.headers['cache-control'], 'public, max-age=31536000, immutable')
assert.equal((await raw(`${BASE}/`)).headers['cache-control'], 'no-cache')
assert.equal((await raw(`${BASE}/api/v2/me`)).headers['cache-control'], 'private, no-store')
step('the image serves precompressed assets, a revalidated page and unstored API answers')

const tabNew = await open('/dashboard')
const other = await open('/jobs')
await deploy('next')
const nextEntry = await entry()
assert.notEqual(nextEntry, newEntry)
const loads = tabNew.loads
// A page this browser never fetched: the ones it has stay usable from its cache.
// The title of the top bar shows before the page does: wait for the reload itself.
const reloaded = tabNew.waitForEvent('load', { timeout: 30000 })
await tabNew.click('button[data-menu]')
await tabNew.getByRole('dialog').locator('a[href="/notifications"]').click()
await reloaded
await tabNew.waitForSelector('a[href="/settings"]')
assert.equal(new URL(tabNew.url()).pathname, '/notifications')
assert.equal(await running(tabNew), nextEntry)
await sleep(3000)
assert.equal(tabNew.loads, loads + 1)
assert.equal(await running(other), newEntry) // untouched until it needs a new page
step('an open tab reloads once when the next version lacks its page')

await deploy('old')
await tabNew.reload()
assert.equal(await running(tabNew), oldEntry)
step('going back to the previous image is seen at the next load')
for (const page of [tabOld, tabNew, other]) assert.deepEqual(page.errors, [])
await browser.close()

await deploy('next')
docker('run', '-d', '--name', `${tag}-proxy`, '--network', NET, '-p', `127.0.0.1:${proxyPort}:80`,
  '-v', `${work}/nginx.conf:/etc/nginx/conf.d/default.conf:ro`, 'nginx:alpine')
const PROXY = `http://127.0.0.1:${proxyPort}`
for (let i = 0; i < 60 && !(await raw(`${PROXY}/health`).then((r) => r.status === 200).catch(() => false)); i++) await sleep(500)
const decode = { br: brotliDecompressSync, gzip: gunzipSync, undefined: (b) => b }
for (const path of [await entry(), '/', '/api/v2/system/control-center']) {
  const plain = (await raw(BASE + path)).body
  for (const accept of ['br, gzip', 'gzip', 'identity']) {
    const got = await raw(PROXY + path, accept)
    const encoding = got.headers['content-encoding']
    assert.ok(!String(encoding).includes(','), `${path}: encoded twice (${encoding})`)
    const body = decode[encoding](got.body)
    if (!path.startsWith('/api/')) assert.deepEqual(body, plain, `${path} ${accept}`)
    else JSON.parse(body)
    console.log(`      nginx ${path.slice(0, 40)} accepts "${accept}": ${encoding ?? 'identity'}, ${got.body.length} bytes`)
  }
}
step('Nginx with gzip on passes compressed files through and never encodes twice')
