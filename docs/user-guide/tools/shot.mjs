// Screenshot helpers for the user guide: a fixed browser setup and targeted WebP images.
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import * as playwright from '../../../scripts/tests/e2e/node_modules/playwright-core/index.mjs'

export { dictionary } from './labels.mjs'
export const GUIDE = fileURLToPath(new URL('..', import.meta.url))
export const SCALE = 1.5
const LOCALES = { fr: 'fr-FR', en: 'en-GB' }

export async function openBrowser(lang, viewport = { width: 1280, height: 900 }) {
  // The browser's own language too: date fields follow it, not the language of the page.
  const browser = await playwright.chromium.launch({
    executablePath: process.env.CHROMIUM_PATH || undefined, args: [`--lang=${LOCALES[lang]}`],
    env: { ...process.env, LANG: `${LOCALES[lang].replace('-', '_')}.UTF-8`, LANGUAGE: LOCALES[lang] },
  })
  const context = await browser.newContext({
    viewport, deviceScaleFactor: SCALE, locale: LOCALES[lang], timezoneId: 'Europe/Paris',
    reducedMotion: 'reduce', colorScheme: 'light',
  })
  await context.route('**/api/v2/**', async (route) => {
    try {
      const response = await route.fetch()
      if (!(response.headers()['content-type'] || '').includes('application/json')) return await route.fulfill({ response })
      await route.fulfill({ response, json: fictionalDisk(await response.json()) })
    } catch { await route.abort().catch(() => {}) }  // the page moved on before the answer
  })
  const page = await context.newPage()
  const converter = await (await browser.newContext()).newPage()

  async function toWebp(png, quality = 0.86) {
    const encoded = await converter.evaluate(async ([data, q]) => {
      const bitmap = await createImageBitmap(await (await fetch(`data:image/png;base64,${data}`)).blob())
      const canvas = new OffscreenCanvas(bitmap.width, bitmap.height)
      canvas.getContext('2d').drawImage(bitmap, 0, 0)
      const blob = await canvas.convertToBlob({ type: 'image/webp', quality: q })
      let binary = ''
      for (const byte of new Uint8Array(await blob.arrayBuffer())) binary += String.fromCharCode(byte)
      return btoa(binary)
    }, [png.toString('base64'), quality])
    return Buffer.from(encoded, 'base64')
  }

  /** Replaces the addresses and folders of the machine taking the pictures by fictional ones. */
  const neutralize = () => page.evaluate(() => {
    const rules = [
      [/https?:\/\/(127\.0\.0\.1|localhost):\d+/g, 'https://link2nas.example.test'],
      // Data folders of the throwaway instance, shown by the system state page.
      [/\/(?:var\/tmp|tmp|home)\/\S*?\/data(?=\/|\s|$)/g, '/app/data'],
    ]
    const clean = (value) => rules.reduce((text, [from, to]) => text.replace(from, to), value)
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const text = clean(node.nodeValue)
      if (text !== node.nodeValue) node.nodeValue = text
    }
    for (const input of document.querySelectorAll('input')) {
      if (clean(input.value) !== input.value) input.value = clean(input.value)
    }
  })

  /** Photographs one element (or several, as one rectangle) with a small margin around it. */
  async function shoot(name, targets, { pad = 12 } = {}) {
    const list = [targets].flat()
    await list[0].scrollIntoViewIfNeeded()
    await page.mouse.move(0, 0)
    await page.evaluate(() => document.fonts.ready)
    await neutralize()
    const boxes = []
    for (const target of list) {
      await target.waitFor({ state: 'visible' })
      boxes.push(await target.boundingBox())
    }
    const size = page.viewportSize()
    const left = Math.max(0, Math.min(...boxes.map((box) => box.x)) - pad)
    const top = Math.max(0, Math.min(...boxes.map((box) => box.y)) - pad)
    const right = Math.min(size.width, Math.max(...boxes.map((box) => box.x + box.width)) + pad)
    const bottom = Math.min(size.height, Math.max(...boxes.map((box) => box.y + box.height)) + pad)
    const clip = { x: left, y: top, width: right - left, height: bottom - top }
    const png = await page.screenshot({ clip, animations: 'disabled', caret: 'hide' })
    const file = join(GUIDE, 'images', lang, `${name}.webp`)
    mkdirSync(dirname(file), { recursive: true })
    let webp = await toWebp(png)
    // A large screen is compressed a little more, to stay under the limit of check.mjs.
    for (const quality of [0.78, 0.7]) if (webp.length > 95 * 1024) webp = await toWebp(png, quality)
    writeFileSync(file, webp)
    console.log(`${lang}/${name}.webp ${Math.round(clip.width)}x${Math.round(clip.height)} ${Math.round(webp.length / 1024)} KiB`)
  }

  return { browser, page, shoot }
}

/** The disk of the machine taking the pictures never shows: 500 GB, 310 GB of which are free. */
function fictionalDisk(value) {
  if (Array.isArray(value)) return value.map(fictionalDisk)
  if (value === null || typeof value !== 'object') return value
  const out = Object.fromEntries(Object.entries(value).map(([key, item]) => [key, fictionalDisk(item)]))
  if (!('total_bytes' in out && 'free_bytes' in out)) return out
  const GB = 1024 ** 3
  const disk = { total_bytes: 500 * GB, used_bytes: 190 * GB, free_bytes: 310 * GB, percent_used: 38, percent_free: 62 }
  for (const key of Object.keys(disk)) if (key in out) out[key] = disk[key]
  return out
}

export const ADMIN = { fr: 'admin@exemple.test', en: 'admin@example.test' }

/** Signs in the administrator of a seeded instance (see seed.py). */
export async function signIn(page, baseUrl, lang) {
  await page.goto(`${baseUrl}/login`)
  await page.locator('input[type="email"]').fill(ADMIN[lang])
  await page.locator('input[type="password"]').fill('guide-demo-password-2026')
  await page.locator('form button[type="submit"]').click()
  await page.waitForURL(/dashboard/)
  await page.waitForLoadState('networkidle')
}

export async function visit(page, url) {
  await page.goto(url)
  await page.waitForLoadState('networkidle')
}

/** The innermost card of the page that carries this heading. */
export const card = (page, title) => page.locator('main div.rounded-lg, main section, main form', {
  has: page.getByRole('heading', { name: title, exact: true }),
}).last()

export const chapterFile = (name) => join(dirname(fileURLToPath(import.meta.url)), 'shots', `${name}.mjs`)
