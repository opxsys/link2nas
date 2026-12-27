import { useEffect } from 'react'
import { useLocation } from 'react-router-dom'
import { getPageTitle } from '@/lib/nav'
import { useAppInfo } from '@/lib/useAppInfo'
import { useI18n } from '@/i18n'

/** Names the browser tab after the page and the configured application. */
export function useDocumentTitle(): void {
  const { pathname } = useLocation()
  const { appInfo } = useAppInfo()
  const { t } = useI18n()
  const appName = appInfo.app_name || 'Link2NAS'
  const title = getPageTitle(pathname, t, appName)

  useEffect(() => {
    document.title = title === appName ? appName : `${title} · ${appName}`
  }, [title, appName])
}
