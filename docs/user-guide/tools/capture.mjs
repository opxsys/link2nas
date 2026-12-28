// Takes the screenshots of one or several chapters, in one language, on a fresh instance.
//   node capture.mjs <env file> <fr|en> <scenario>…   (see capture.sh, which starts the instance)
import { readFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { chapterFile, dictionary, openBrowser } from './shot.mjs'

const [envFile, lang, ...scenarios] = process.argv.slice(2)
if (!envFile || !['fr', 'en'].includes(lang) || scenarios.length === 0) {
  console.error('usage: node capture.mjs <env file> <fr|en> <scenario>…')
  process.exit(2)
}
const env = Object.fromEntries(readFileSync(envFile, 'utf8').trim().split('\n').map((line) => line.split(/=(.*)/s)))
const { browser, page, shoot } = await openBrowser(lang)
try {
  for (const name of scenarios) {
    const { default: scenario } = await import(pathToFileURL(chapterFile(name)))
    await scenario({ page, shoot, lang, t: dictionary(lang), baseUrl: env.BASE_URL })
  }
} finally {
  await browser.close()
}
