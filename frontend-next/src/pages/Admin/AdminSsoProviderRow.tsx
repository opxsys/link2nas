import { Pencil, Trash2, FlaskConical, Loader2, CheckCircle2, KeyRound } from 'lucide-react'
import ServerError from '@/components/common/ServerError'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'
import type { AdminOidcProvider } from './admin.types'

interface DiscoveryResult {
  ok: boolean
  error?: string
}

interface Props {
  provider: AdminOidcProvider
  testResult: DiscoveryResult | null
  testPending: boolean
  onEdit: () => void
  onDelete: () => void
  onTest: () => void
}

export default function AdminSsoProviderRow({ provider, testResult, testPending, onEdit, onDelete, onTest }: Props) {
  const { t } = useI18n()

  return (
    <li className="flex flex-col gap-2 rounded-md border border-border bg-background px-4 py-3">
      <div className="min-w-0 [overflow-wrap:anywhere]">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold text-foreground">{provider.name}</span>
          <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">{provider.slug}</span>
          <span className={provider.enabled
            ? 'rounded-full bg-success-soft px-2 py-0.5 text-xs font-medium text-success'
            : 'rounded-full bg-muted px-2 py-0.5 text-xs font-medium text-muted-foreground'}>
            {t(provider.enabled ? 'adminSsoEnabled' : 'adminSsoDisabled')}
          </span>
          {provider.has_client_secret ? (
            <span className="flex items-center gap-1 text-xs text-muted-foreground">
              <KeyRound size={11} aria-hidden="true" />
              {t('adminSsoHasSecret')}
            </span>
          ) : (
            <span className="text-xs text-destructive">{t('adminSsoNoSecret')}</span>
          )}
        </div>
        <p className="mt-0.5 text-xs text-muted-foreground">{provider.issuer}</p>
      </div>

      {testResult !== null && (testResult.ok
        ? (
          <p className="flex items-center gap-1.5 text-xs text-success" role="status">
            <CheckCircle2 size={12} aria-hidden="true" /> {t('adminSsoDiscoveryOk')}
          </p>
        )
        : <ServerError raw={testResult.error ?? ''} fallback={t('adminSsoDiscoveryFailed')} />)}

      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" size="sm" className="gap-1.5" onClick={onTest} disabled={testPending}>
          {testPending
            ? <Loader2 size={13} className="animate-spin" aria-hidden="true" />
            : <FlaskConical size={13} aria-hidden="true" />}
          {t('adminSsoTestDiscovery')}
        </Button>
        <Button type="button" variant="outline" size="sm" className="gap-1.5" onClick={onEdit}
          aria-label={`${t('adminEditShort')} : ${provider.name}`}>
          <Pencil size={13} aria-hidden="true" /> {t('adminEditShort')}
        </Button>
        <Button type="button" variant="ghost" size="sm" className="gap-1.5 text-destructive hover:text-destructive" onClick={onDelete}
          aria-label={`${t('delete')} : ${provider.name}`}>
          <Trash2 size={13} aria-hidden="true" /> {t('delete')}
        </Button>
      </div>
    </li>
  )
}
