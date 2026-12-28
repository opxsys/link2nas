// Writes the generated parts of the guide from chapters.json: the navigation of each
// chapter and the table of contents of each language. Chapters not written yet are
// listed without a link, so nothing is ever broken.
//   node docs/user-guide/tools/nav.mjs
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const GUIDE = fileURLToPath(new URL('..', import.meta.url))
export const book = JSON.parse(readFileSync(new URL('./chapters.json', import.meta.url), 'utf8'))
const ORDER = book.parts.flatMap((part) => part.chapters)
const TEXT = {
  fr: { toc: 'Sommaire', previous: 'Précédent', next: 'Suivant', other: 'en', switch: 'English version', soon: '(à venir)', colon: ' : ' },
  en: { toc: 'Contents', previous: 'Previous', next: 'Next', other: 'fr', switch: 'Version française', soon: '(coming soon)', colon: ': ' },
}

const fileOf = (number, lang) => `${book.chapters[number][lang][0]}.md`
const exists = (number, lang) => existsSync(join(GUIDE, lang, fileOf(number, lang)))

function entry(number, lang) {
  const title = `${Number(number)}. ${book.chapters[number][lang][1]}`
  return exists(number, lang) ? `[${title}](${fileOf(number, lang)})` : `${title} *${TEXT[lang].soon}*`
}

function navigation(number, lang) {
  const words = TEXT[lang]
  const at = ORDER.indexOf(number)
  const other = exists(number, words.other) ? ` · [${words.switch}](../${words.other}/${fileOf(number, words.other)})` : ''
  const steps = []
  if (at > 0) steps.push(`← ${words.previous}${words.colon}${entry(ORDER[at - 1], lang)}`)
  if (at < ORDER.length - 1) steps.push(`${words.next}${words.colon}${entry(ORDER[at + 1], lang)} →`)
  return `[${words.toc}](README.md)${other}\n\n${steps.join(' · ')}`
}

const contents = (lang) => book.parts
  .map((part) => `### ${part[lang]}\n\n${part.chapters.map((number) => `- ${entry(number, lang)}`).join('\n')}`)
  .join('\n\n')

function fill(path, marker, body) {
  const block = new RegExp(`<!-- ${marker}:start -->[\\s\\S]*?<!-- ${marker}:end -->`, 'g')
  const source = readFileSync(path, 'utf8')
  if (!block.test(source)) throw new Error(`${path}: no ${marker} markers`)
  writeFileSync(path, source.replace(block, `<!-- ${marker}:start -->\n${body}\n<!-- ${marker}:end -->`))
}

for (const lang of ['fr', 'en']) {
  fill(join(GUIDE, lang, 'README.md'), 'toc', contents(lang))
  for (const number of ORDER) {
    if (exists(number, lang)) fill(join(GUIDE, lang, fileOf(number, lang)), 'nav', navigation(number, lang))
  }
}
console.log('navigation written')
