// Keyboard behaviour of every window (finding F5): the focus goes in, stays in,
// Escape closes, and the focus returns to the button that opened it.
//   node keyboard.mjs <env file> [chromium|firefox|webkit]
import { WINDOWS } from './pages.mjs'
import { launch, openSession, readEnv, signIn } from './session.mjs'

const [envFile, engine = 'chromium'] = process.argv.slice(2)
const env = readEnv(envFile)
const browser = await launch(engine)
const token = await signIn(env)

// The same two windows, opened from the phone bars.
const PHONE = WINDOWS.filter((w) => w.name === 'menu' || w.name === 'account')
  .map((w) => ({ ...w, name: `${w.name}-phone`, size: { width: 390, height: 844 } }))

/** Where the focus is: in the window, lost to the browser's own bars, or on the page behind. */
const where = (page) => page.evaluate(() => {
  const active = document.activeElement
  if (!active || active === document.body) return 'browser'
  return active.closest('[role="dialog"]') ? 'window' : `behind: ${active.outerHTML.slice(0, 80)}`
})

async function check(item) {
  const session = await openSession(browser, env, { token, ...item.size })
  const { page } = session
  const problems = []
  try {
    await session.goto(item.path)
    await item.prepare?.(page)
    const opener = item.opener(page)
    await opener.focus()
    await page.keyboard.press('Enter')
    await page.locator('[role="dialog"]').waitFor({ timeout: 4000 })
    await page.waitForTimeout(100)
    if (await where(page) !== 'window') problems.push('the focus did not enter the window')
    for (const key of [...Array(25).fill('Tab'), ...Array(8).fill('Shift+Tab')]) {
      await page.keyboard.press(key)
      const place = await where(page)
      if (place.startsWith('behind')) {
        problems.push(`${key} reached the page behind (${place})`)
        break
      }
    }
    // Back into the window if the focus was left in the browser's bars.
    if (await where(page) !== 'window') await page.locator('[role="dialog"] button').first().focus()
    await page.keyboard.press('Escape')
    await page.locator('[role="dialog"]').waitFor({ state: 'detached', timeout: 2000 })
      .catch(() => problems.push('Escape did not close it'))
    const back = item.returnsTo?.(page) ?? opener
    if (!await back.evaluate((el) => el === document.activeElement).catch(() => false)) {
      problems.push('the focus did not return to the opener')
    }
    if (session.errors.length) problems.push(`script error: ${session.errors[0]}`)
  } catch (error) {
    problems.push(error.message.split('\n')[0])
  }
  await session.close()
  return problems
}

let failed = 0
for (const item of [...WINDOWS, ...PHONE]) {
  const problems = await check(item)
  if (problems.length) failed += 1
  console.log(problems.length ? 'KO' : 'OK', item.name, problems.join('; '))
}
await browser.close()
console.log(`${engine}: ${WINDOWS.length + PHONE.length - failed}/${WINDOWS.length + PHONE.length} windows pass`)
process.exit(failed ? 1 : 0)
