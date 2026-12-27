import { useCallback } from 'react'
import { useI18n } from '@/i18n'
import { explainError } from '@/lib/jobErrors'
import { EVENT_RULES, EVENT_STATUS, EVENT_TYPES } from './events'
import { translate } from './translate'

/** A notification event in the user's words; what is not known is shown as the server wrote it. */
export function useEventWords() {
  const { lang, t } = useI18n()
  // The message of a failure is the job's own: it has its explanation already.
  const words = useCallback((raw: string) => {
    const known = explainError(raw)
    return known ? t(known.title) : translate(raw, lang, EVENT_RULES, raw).text
  }, [lang, t])
  const type = useCallback((code: string) => (EVENT_TYPES[code] ? t(EVENT_TYPES[code]) : code), [t])
  const status = useCallback((code: string) => (EVENT_STATUS[code] ? t(EVENT_STATUS[code]) : code), [t])
  return { words, type, status }
}
