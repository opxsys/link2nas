import { Link } from 'react-router-dom'
import { useAppInfo } from '@/lib/useAppInfo'
import { resolveHomePath, useIntegrationSettings } from '@/lib/useIntegrationSettings'
import { cn } from '@/lib/utils'
import { useI18n } from '@/i18n'

/** The configured application name, leading to the home page the account chose. */
export default function BrandLink({ compact = false }: { compact?: boolean }) {
  const { appInfo } = useAppInfo()
  const { settings } = useIntegrationSettings()
  const { t } = useI18n()
  const appName = appInfo.app_name || 'Link2NAS'

  return (
    <Link
      to={resolveHomePath(settings)}
      aria-label={`${appName} — ${t('ariaGoHome')}`}
      title={appName}
      className={cn(
        'flex min-h-8 min-w-0 max-w-full items-center rounded-md font-semibold text-sidebar-foreground transition-opacity hover:opacity-70 pointer-coarse:min-h-11',
        compact ? 'px-1 text-xs' : 'px-3 text-base',
      )}
    >
      <span className="truncate">{appName}</span>
    </Link>
  )
}
