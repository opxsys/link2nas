// The interface labels of one language, read from the application's own dictionary.
import { readFileSync } from 'node:fs'

export function labelsOf(lang) {
  const source = readFileSync(new URL(`../../../frontend-next/src/i18n/${lang}.ts`, import.meta.url), 'utf8')
  const labels = new Map()
  const entry = /^\s+(\w+):\s*(?:'((?:\\.|[^'\\])*)'|"((?:\\.|[^"\\])*)")\s*,?\s*$/gm
  for (const [, key, single, double] of source.matchAll(entry)) {
    labels.set(key, (single ?? double).replace(/\\(['"\\])/g, '$1'))
  }
  return labels
}

/** A lookup by key that fails loudly when a label disappears from the application. */
export function dictionary(lang) {
  const labels = labelsOf(lang)
  return (key) => {
    if (!labels.has(key)) throw new Error(`no interface label "${key}" in ${lang}.ts`)
    return labels.get(key)
  }
}
