import { useCallback } from 'react'
import { useI18n } from '@/i18n'
import { APP_RULES } from './app'
import { translate } from './translate'

/**
 * A refusal as one sentence in the user's language, for the places that hold a string.
 * When the sentence does not say it all, the server's words follow it.
 */
export function useErrorText() {
  const { lang } = useI18n()
  return useCallback((err: unknown, fallback: string): string => {
    const raw = err instanceof Error ? err.message : ''
    const { text, detail } = translate(raw, lang, APP_RULES, fallback)
    return detail ? `${text} (${detail})` : text
  }, [lang])
}
