// Entry point, started by run.sh against its throwaway instance.
import { seed, startForwarder } from './lib/instance.mjs'
import { openBrowser } from './lib/browser.mjs'
import { authScenarios } from './scenarios/auth.mjs'
import { magnetScenarios } from './scenarios/magnet.mjs'

const EXPECTED = 15

await startForwarder()
const token = await seed()
const session = await openBrowser()
const scenarios = [...authScenarios(session), ...magnetScenarios(session, token)]

let failed = 0
for (const [name, scenario] of scenarios) {
  try {
    await scenario()
    console.log('OK   ', name)
  } catch (e) {
    failed++
    const where = new URL(session.page.url()).pathname // no query or fragment: they hold keys
    console.log('FAIL ', name, '-', e.message.split('\n')[0].slice(0, 170), '| at', where)
  }
}
for (const error of new Set(session.errors)) console.log('JS error:', error.slice(0, 160))
await session.browser.close()

const ok = scenarios.length === EXPECTED && failed === 0 && session.errors.length === 0
console.log(`[INFO] ${scenarios.length - failed}/${EXPECTED} scenarios passed, ${session.errors.length} JavaScript errors`)
process.exit(ok ? 0 : 1)
