import { useCallback } from 'react'
import { useI18n } from '@/i18n'
import { APP_RULES } from './app'
import { translate, type Said } from './translate'

/** What to show for a server message, in the signed-in user's language. */
export function useSay() {
  const { lang, t } = useI18n()
  return useCallback(
    (raw: string, fallback: string): Said & { detailLabel: string } =>
      ({ ...translate(raw, lang, APP_RULES, fallback), detailLabel: t('techDetail') }),
    [lang, t],
  )
}
