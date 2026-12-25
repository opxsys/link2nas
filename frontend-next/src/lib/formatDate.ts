// Building a formatter costs far more than using it: one per locale.
const formats = new Map<string, Intl.DateTimeFormat>()

/**
 * The one date format of the interface: short date and time, written the way the
 * browser does it when it speaks the application's language.
 */
export function formatDateTime(value: string | null | undefined, lang: string): string | null {
  if (!value) return null
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return null
  const own = typeof navigator === 'undefined' ? '' : navigator.language
  const locale = own.toLowerCase().startsWith(lang) ? own : lang
  let format = formats.get(locale)
  if (!format) {
    format = new Intl.DateTimeFormat(locale, { dateStyle: 'short', timeStyle: 'short' })
    formats.set(locale, format)
  }
  return format.format(date)
}
