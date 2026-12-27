// DESIGN.md: one solid mandarine element per screen or window. Lists the others.
//   node mandarine.mjs <env file>
import { PRIVATE, PUBLIC, WINDOWS } from './pages.mjs'
import { launch, openSession, readEnv, signIn } from './session.mjs'

const env = readEnv(process.argv[2])
const browser = await launch('chromium')
const token = await signIn(env)

function solid() {
  const root = document.querySelector('[role="dialog"]') ?? document.body
  return [...root.querySelectorAll('*')]
    .filter((el) => el.getClientRects().length && getComputedStyle(el).backgroundColor === 'rgb(255, 138, 61)')
    .map((el) => (el.textContent.trim() || el.getAttribute('aria-label') || el.tagName).slice(0, 40))
}

let extra = 0
for (const [group, list] of [['public', PUBLIC], ['private', PRIVATE], ['window', WINDOWS]]) {
  const session = await openSession(browser, env, { token: group === 'public' ? undefined : token, theme: 'light', width: 1440, height: 900 })
  for (const item of list) {
    try {
      await session.goto(item.path)
      await item.prepare?.(session.page)
      if (group === 'window') {
        await item.opener(session.page).click()
        await session.page.locator('[role="dialog"]').waitFor()
      }
      const found = await session.page.evaluate(solid)
      if (found.length > 1) {
        extra += 1
        console.log(item.name, found.length, '::', found.join(' | '))
      }
    } catch (error) {
      console.log(item.name, '!!', error.message.split('\n')[0])
    }
  }
  await session.close()
}
console.log(`screens with more than one: ${extra}`)
await browser.close()
