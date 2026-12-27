// Entry point, started by run.sh against its throwaway instance.
import { emptyInstance, seed, startForwarder } from './lib/instance.mjs'
import { openBrowser } from './lib/browser.mjs'
import { authScenarios } from './scenarios/auth.mjs'
import { magnetScenarios } from './scenarios/magnet.mjs'
import { accountScenarios } from './scenarios/accounts.mjs'
import { setupScenarios } from './scenarios/setup.mjs'

const EXPECTED = 24

await startForwarder()
await emptyInstance()
const session = await openBrowser()
let ran = 0
let failed = 0

async function play(scenarios) {
  for (const [name, scenario] of scenarios) {
    ran++
    try {
      await scenario()
      console.log('OK   ', name)
    } catch (e) {
      failed++
      const where = new URL(session.page.url()).pathname // no query or fragment: they hold keys
      console.log('FAIL ', name, '-', e.message.split('\n')[0].slice(0, 170), '| at', where)
    }
  }
}

// The first account comes from the sign-in page; the instance is configured after it.
await play(setupScenarios(session))
const token = await seed()
// The account scenarios change who is signed in: they come last.
await play([...authScenarios(session), ...magnetScenarios(session, token), ...accountScenarios(session, token)])
for (const error of new Set(session.errors)) console.log('JS error:', error.slice(0, 160))
await session.browser.close()

const ok = ran === EXPECTED && failed === 0 && session.errors.length === 0
console.log(`[INFO] ${ran - failed}/${EXPECTED} scenarios passed, ${session.errors.length} JavaScript errors`)
process.exit(ok ? 0 : 1)
