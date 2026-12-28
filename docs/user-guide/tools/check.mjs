// Checks the user guide: links and anchors, images (present, used, described, sized),
// French/English parity, interface labels, covered version and weight.
//   node docs/user-guide/tools/check.mjs
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { labelsOf } from './labels.mjs'

const GUIDE = fileURLToPath(new URL('..', import.meta.url))
const book = JSON.parse(readFileSync(new URL('./chapters.json', import.meta.url), 'utf8'))
const LIMITS = { image: 100 * 1024, total: 5 * 1024 * 1024 }
const SCALE = 1.5
const problems = []
const fail = (file, message) => problems.push(`${relative(GUIDE, file)}: ${message}`)

const prose = (path) => readFileSync(path, 'utf8').replace(/```[\s\S]*?```/g, '')
const headings = (text) => [...text.matchAll(/^(#{1,6}) (.+)$/gm)].map((match) => ({ level: match[1].length, title: match[2] }))
const anchorOf = (title) => title.toLowerCase().replace(/[^\p{L}\p{N}_\- ]/gu, '').replace(/ /g, '-')

function webpWidth(path) {
  const data = readFileSync(path)
  const chunk = data.toString('latin1', 12, 16)
  if (chunk === 'VP8 ') return data.readUInt16LE(26) & 0x3fff
  if (chunk === 'VP8L') return (data.readUInt32LE(21) & 0x3fff) + 1
  return data.readUIntLE(24, 3) + 1
}

const used = new Set()
function checkFile(file) {
  const text = prose(file)
  const images = [...text.matchAll(/<img\s+([^>]*)>/g)].map((match) => Object.fromEntries(
    [...match[1].matchAll(/(\w+)="([^"]*)"/g)].map(([, key, value]) => [key, value])))
  for (const { src, alt, width } of images) {
    const path = resolve(dirname(file), src ?? '')
    if (!existsSync(path)) { fail(file, `missing image ${src}`); continue }
    used.add(path)
    if (!alt || alt.length < 20) fail(file, `image without a descriptive alt text: ${src}`)
    if (!(Number(width) > 0) || Number(width) > Math.ceil(webpWidth(path) / SCALE)) fail(file, `width ${width} does not suit ${src}`)
  }
  if (/!\[/.test(text)) fail(file, 'use <img src alt width> rather than a Markdown image')
  for (const [, target] of text.matchAll(/\]\(([^)\s]+)\)/g)) {
    if (/^(https?:|mailto:)/.test(target)) continue
    const [path, anchor] = target.split('#')
    const linked = path ? resolve(dirname(file), path) : file
    if (!existsSync(linked)) fail(file, `broken link ${target}`)
    else if (anchor && !headings(prose(linked)).some((h) => anchorOf(h.title) === anchor)) fail(file, `missing anchor ${target}`)
  }
  if (/192\.168\.|\/home\/|@gmail\./.test(text)) fail(file, 'private address or path')
}

const chapters = {}
for (const lang of ['fr', 'en']) {
  const values = new Set(labelsOf(lang).values())
  for (const name of readdirSync(join(GUIDE, lang)).filter((n) => n.endsWith('.md'))) {
    const file = join(GUIDE, lang, name)
    checkFile(file)
    if (name === 'README.md') continue
    const number = name.slice(0, 2)
    const text = prose(file)
    if (book.chapters[number]?.[lang][0] !== name.slice(0, -3)) fail(file, 'file name not listed in chapters.json')
    if (!text.includes(book.version)) fail(file, `covered version ${book.version} not stated`)
    if (text.split('<!-- nav:start -->').length !== 3) fail(file, 'navigation expected at the top and the bottom')
    for (const [, label] of text.matchAll(/\*\*([^*\n]+)\*\*/g)) {
      if (!values.has(label)) fail(file, `bold text is not an interface label: "${label}"`)
    }
    chapters[number] ??= {}
    chapters[number][lang] = {
      levels: headings(text).map((h) => h.level).join(''),
      images: [...text.matchAll(/src="\.\.\/images\/(?:fr|en)\/([^"]+)"/g)].map((m) => m[1]).join(' '),
    }
  }
}
for (const [number, { fr, en }] of Object.entries(chapters)) {
  const at = join(GUIDE, `chapter ${number}`)
  if (!fr || !en) fail(at, 'exists in one language only')
  else if (fr.levels !== en.levels) fail(at, 'French and English headings differ')
  else if (fr.images !== en.images) fail(at, 'French and English images differ')
}

let total = 0
const walk = (dir) => readdirSync(dir, { withFileTypes: true })
  .flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]))
for (const image of walk(join(GUIDE, 'images'))) {
  const { size } = statSync(image)
  total += size
  if (size > LIMITS.image) fail(image, `${Math.round(size / 1024)} KiB, more than ${LIMITS.image / 1024}`)
  if (!used.has(image)) fail(image, 'image not used by any page')
}
if (total > LIMITS.total) fail(join(GUIDE, 'images'), 'weight budget exceeded')

console.log(`${Object.keys(chapters).length} chapter(s), ${used.size} images, ${Math.round(total / 1024)} KiB of ${LIMITS.total / 1024}`)
if (problems.length) {
  console.error(problems.map((p) => `[KO] ${p}`).join('\n'))
  process.exit(1)
}
console.log('[OK] user guide checks passed')
