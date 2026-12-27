// Sizes, written with the units and the decimal mark of the user's language.
const UNITS = { en: ['B', 'KB', 'MB', 'GB', 'TB'], fr: ['o', 'Ko', 'Mo', 'Go', 'To'] }
const formats = new Map<string, Intl.NumberFormat>()

/** `decimals` applies above the byte; `precise` adds one from the gigabyte on. */
export function writeBytes(bytes: number, lang: string, { precise = false } = {}): string {
  const units = UNITS[lang === 'fr' ? 'fr' : 'en']
  const i = bytes > 0 ? Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1) : 0
  const decimals = i === 0 ? 0 : precise && i >= 3 ? 2 : 1
  const key = `${lang} ${decimals}`
  let format = formats.get(key)
  if (!format) {
    format = new Intl.NumberFormat(lang === 'fr' ? 'fr' : 'en', {
      minimumFractionDigits: decimals, maximumFractionDigits: decimals, useGrouping: false,
    })
    formats.set(key, format)
  }
  return `${format.format(bytes > 0 ? bytes / 1024 ** i : 0)} ${units[i]}`
}

/** A percentage with the decimal mark of the language. */
export function writePercent(value: number, lang: string): string {
  return `${value.toLocaleString(lang === 'fr' ? 'fr-FR' : 'en-US', { maximumFractionDigits: 1 })} %`
}
