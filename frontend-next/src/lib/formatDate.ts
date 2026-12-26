// Building a formatter costs far more than using it: one per locale and shape.
const formats = new Map<string, Intl.DateTimeFormat>()

function written(value: string | Date | null | undefined, lang: string, withTime: boolean): string | null {
  if (!value) return null
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return null
  const own = typeof navigator === 'undefined' ? '' : navigator.language
  const locale = own.toLowerCase().startsWith(lang) ? own : lang
  const key = `${locale} ${withTime}`
  let format = formats.get(key)
  if (!format) {
    format = new Intl.DateTimeFormat(locale, { dateStyle: 'short', ...(withTime ? { timeStyle: 'short' } : {}) })
    formats.set(key, format)
  }
  return format.format(date)
}

/**
 * The one date format of the interface: short date and time, written the way the
 * browser does it when it speaks the application's language.
 */
export const formatDateTime = (value: string | Date | null | undefined, lang: string) => written(value, lang, true)

/** The same date without the time, for what is only known to the day. */
export const formatDate = (value: string | Date | null | undefined, lang: string) => written(value, lang, false)
