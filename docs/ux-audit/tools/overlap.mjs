// Controls painted over text (or the reverse), on every signed-in page.
//   node overlap.mjs <env file> [width,width]
import { PRIVATE } from './pages.mjs'
import { launch, openSession, readEnv, signIn } from './session.mjs'

const [envFile, list = '360,390,820'] = process.argv.slice(2)
const env = readEnv(envFile)
const browser = await launch('chromium')
const token = await signIn(env)

/** Runs in the page: each control and text that share painted pixels. */
function overlaps() {
  // An open modal window covers the page: only what it holds can be painted over.
  const root = document.querySelector('dialog:modal') ?? document.body
  const controls = [...root.querySelectorAll('button, a[href], input, select, textarea')]
    .filter((el) => el.getClientRects().length && getComputedStyle(el).visibility !== 'hidden')
  const texts = []
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT)
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    // Folded-away text is not painted.
    const hidden = node.parentElement.closest('.sr-only, option, select, details:not([open]) > :not(summary)')
    if (node.textContent.trim() && !hidden) texts.push(node)
  }
  /** The part of a text rectangle its scrolling or truncating ancestors leave visible. */
  const visible = (node, rect) => {
    let { left, right, top, bottom } = rect
    for (let el = node.parentElement; el && el !== document.body; el = el.parentElement) {
      if (getComputedStyle(el).overflowX === 'visible') continue
      const box = el.getBoundingClientRect()
      left = Math.max(left, box.left)
      right = Math.min(right, box.right)
      top = Math.max(top, box.top)
      bottom = Math.min(bottom, box.bottom)
    }
    return { left, right, top, bottom }
  }
  const found = new Set()
  for (const control of controls) {
    control.scrollIntoView({ block: 'center', inline: 'nearest' })
    const box = control.getBoundingClientRect()
    const row = control.closest('tr')
    for (const node of texts) {
      if (control.contains(node)) continue
      // In its own row, a button may be taller than its label to be easy to touch:
      // there the label is what must stay clear.
      let a = box
      if (row?.contains(node) && control.textContent.trim()) {
        const label = document.createRange()
        label.selectNodeContents(control)
        a = label.getBoundingClientRect()
      }
      const range = document.createRange()
      range.selectNodeContents(node)
      for (const rect of range.getClientRects()) {
        const b = visible(node, rect)
        const width = Math.min(a.right, b.right) - Math.max(a.left, b.left)
        const height = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top)
        if (width < 4 || height < 4) continue
        // Only what is really painted there: clipped or covered content does not count.
        const top = document.elementFromPoint(Math.max(a.left, b.left) + width / 2, Math.max(a.top, b.top) + height / 2)
        if (!top || !(control.contains(top) || node.parentElement.contains(top))) continue
        const name = control.getAttribute('aria-label') || control.textContent.trim() || control.tagName
        found.add(`${name.slice(0, 40)} / ${node.textContent.trim().slice(0, 40)}`)
      }
    }
  }
  return [...found]
}

let total = 0
for (const width of list.split(',').map(Number)) {
  const session = await openSession(browser, env, { token, theme: 'light', width, height: 900, mobile: width < 1024 })
  for (const item of PRIVATE) {
    try {
      await session.goto(item.path)
      await item.prepare?.(session.page)
      const found = await session.page.evaluate(overlaps)
      total += found.length
      if (found.length) console.log(width, item.name, `${found.length}:`, found.slice(0, 3).join(' | '))
    } catch (error) {
      console.log(width, item.name, '!!', error.message.split('\n')[0])
    }
  }
  await session.close()
}
console.log(`overlaps: ${total}`)
await browser.close()
