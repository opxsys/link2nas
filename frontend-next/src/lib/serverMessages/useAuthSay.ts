import { useCallback } from 'react'
import { useAuthI18n } from '@/i18n'
import { AUTH_RULES } from './auth'
import { translate } from './translate'

/** What to show for a server message on a public page. */
export function useAuthSay() {
  const { lang, t } = useAuthI18n()
  return useCallback(
    (raw: string, fallback: string) => ({ ...translate(raw, lang, AUTH_RULES, fallback), detailLabel: t('techDetail') }),
    [lang, t],
  )
}
