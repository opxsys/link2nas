import { useState } from 'react'
import {
  Cloud, Loader2, Star, PowerOff, Power, Trash2, KeyRound, Pencil,
  FlaskConical, CheckCircle2, XCircle, AlertTriangle,
} from 'lucide-react'
import RowAction, { ROW_ACTIONS } from './RowAction'
import TestFailure from './TestFailure'
import { testProviderConfig } from '@/api/provider-configs'
import { ApiError } from '@/api/client'
import type { ProviderConfig } from '@/api/provider-configs'
import { useI18n } from '@/i18n'
import { formatDate } from '@/lib/formatDate'
import { PROVIDER_ICON as TYPE_ICON, PROVIDER_LABEL as TYPE_LABEL } from '@/lib/provider-types'

type TestStatus = 'idle' | 'testing' | 'ok' | 'error'

function parseExpiry(value: string | null): Date | null {
  if (!value) return null
  const iso = new Date(value)
  if (!isNaN(iso.getTime())) return iso
  const n = Number(value)
  if (!isNaN(n) && n > 0) {
    // Unix seconds (10-digit, up to ~2286) vs milliseconds (13-digit)
    const ms = n < 1e10 ? n * 1000 : n
    const d = new Date(ms)
    if (!isNaN(d.getTime())) return d
  }
  return null
}

type ExpiryStatus = 'unknown' | 'expired' | 'critical' | 'warning' | 'ok'

function getExpiryStatus(value: string | null): ExpiryStatus {
  const d = parseExpiry(value)
  if (!d) return 'unknown'
  const now = new Date()
  const diffDays = (d.getTime() - now.getTime()) / (1000 * 60 * 60 * 24)
  if (diffDays < 0) return 'expired'
  if (diffDays <= 7) return 'critical'
  if (diffDays <= 30) return 'warning'
  return 'ok'
}

const EXPIRY_BADGE_CLASS: Record<ExpiryStatus, string> = {
  unknown:  'border-border bg-muted text-muted-foreground',
  expired:  'border-destructive/30 bg-destructive-soft text-destructive',
  critical: 'border-destructive/30 bg-destructive-soft text-destructive',
  warning:  'border-warning/30 bg-warning-soft text-warning',
  ok:       'border-success/30 bg-success-soft text-success',
}

const EXPIRY_TEXT_CLASS: Record<ExpiryStatus, string> = {
  unknown:  'text-muted-foreground',
  expired:  'text-destructive',
  critical: 'text-destructive',
  warning:  'text-warning',
  ok:       'text-muted-foreground',
}

interface Props {
  config: ProviderConfig
  actingAction: 'toggle' | 'default' | null
  isLastActiveDefault: boolean
  onEdit: () => void
  onToggleEnabled: () => void
  onSetDefault: () => void
  onDelete: () => void
  onReload: () => void
}

export default function ProviderRow({
  config, actingAction, isLastActiveDefault,
  onEdit, onToggleEnabled, onSetDefault, onDelete, onReload,
}: Props) {
  const { t, lang } = useI18n()
  const acting = actingAction !== null
  const [testStatus, setTestStatus] = useState<TestStatus>('idle')
  const [testMessage, setTestMessage] = useState('')

  const Icon = TYPE_ICON[config.provider_type] ?? Cloud
  const typeLabel = TYPE_LABEL[config.provider_type] ?? config.provider_type
  const expiryLabel = formatDate(parseExpiry(config.account_expires_at), lang)
  const expiryStatus = getExpiryStatus(config.account_expires_at)
  const isExpired = expiryStatus === 'expired'

  async function handleTest() {
    setTestStatus('testing')
    setTestMessage('')
    try {
      const result = await testProviderConfig(config.id)
      const username = result.provider_user?.['username'] as string | undefined
      setTestStatus('ok')
      setTestMessage(username ? `${t('providerConnected')} — ${username}` : t('providerConnected'))
      onReload()
    } catch (err) {
      setTestStatus('error')
      setTestMessage(err instanceof ApiError ? err.message : t('testFailed'))
    }
  }

  return (
    <div className="flex flex-wrap items-start gap-4 rounded-lg border border-border p-4">
      <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md bg-muted text-foreground">
        <Icon size={18} aria-hidden="true" />
      </div>

      <div className="min-w-0 grow basis-40">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-sm font-medium text-foreground">{config.name}</span>
          <span className="rounded-full bg-muted px-2 py-0.5 text-xs text-muted-foreground">{typeLabel}</span>
          {config.is_enabled && (
            <span className="rounded-full bg-success-soft px-2 py-0.5 text-xs font-medium text-success">{t('badgeActive')}</span>
          )}
          {config.is_default && (
            <span className="rounded-full bg-primary/10 px-2 py-0.5 text-xs font-medium text-primary">{t('badgeDefault')}</span>
          )}
          {config.has_api_key && (
            <span className="inline-flex items-center gap-1 rounded-full bg-muted px-2 py-0.5 text-xs text-muted-foreground">
              <KeyRound size={10} aria-hidden="true" /> {t('badgeApiKeySet')}
            </span>
          )}
          {(expiryStatus === 'expired' || expiryStatus === 'critical') && (
            <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium ${EXPIRY_BADGE_CLASS[expiryStatus]}`}>
              <AlertTriangle size={10} aria-hidden="true" />
              {expiryStatus === 'expired' ? t('badgeExpired') : t('badgeExpiresSoon')}
            </span>
          )}
          {expiryStatus === 'warning' && (
            <span className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium ${EXPIRY_BADGE_CLASS.warning}`}>
              <AlertTriangle size={10} aria-hidden="true" /> {t('badgeExpiresSoon')}
            </span>
          )}
        </div>

        {expiryLabel && (
          <p className={`mt-0.5 text-xs ${EXPIRY_TEXT_CLASS[expiryStatus]}`}>
            {isExpired ? t('badgeExpired') : t('labelExpires')}: {expiryLabel}
          </p>
        )}

        {testStatus === 'testing' && (
          <div className="mt-1 flex items-center gap-1.5 text-xs text-muted-foreground">
            <Loader2 size={11} className="animate-spin" aria-hidden="true" />
            <span>{t('testing')}</span>
          </div>
        )}

        {testStatus === 'ok' && (
          <div className="mt-2 flex items-center gap-1.5 rounded-md border border-success/30 bg-success-soft px-2.5 py-1.5 text-xs text-success">
            <CheckCircle2 size={11} aria-hidden="true" />
            <span>{testMessage}</span>
          </div>
        )}

        {testStatus === 'error' && (
          <div className="mt-2 flex items-start gap-1.5 rounded-md border border-destructive/30 bg-destructive-soft px-2.5 py-1.5 text-xs text-destructive">
            <XCircle size={11} className="mt-0.5 shrink-0" aria-hidden="true" />
            <TestFailure message={testMessage} />
          </div>
        )}
      </div>

      <div className={ROW_ACTIONS}>
        <RowAction icon={Pencil} label={t('titleEdit')} disabled={acting}
          aria-label={`${t('titleEdit')} ${config.name}`} onClick={onEdit} />

        <RowAction icon={FlaskConical} label={t('btnTest')} busy={testStatus === 'testing'}
          disabled={acting || testStatus === 'testing' || !config.is_enabled}
          aria-label={`${t('testConnection')} ${config.name}`}
          title={!config.is_enabled ? t('provEnableFirst') : t('testConnection')}
          onClick={handleTest} />

        <RowAction icon={config.is_enabled ? PowerOff : Power}
          label={config.is_enabled ? t('titleDisable') : t('titleEnable')}
          busy={acting && actingAction === 'toggle'}
          disabled={acting || (config.is_default && !isLastActiveDefault)}
          title={
            config.is_default && !isLastActiveDefault ? t('provSetAnotherDefault')
              : isLastActiveDefault ? t('provDisableLastWarning')
              : undefined
          }
          aria-label={`${config.is_enabled ? t('titleDisable') : t('titleEnable')} ${config.name}`}
          onClick={onToggleEnabled} />

        {!config.is_default && (
          <RowAction icon={Star} label={t('setAsDefault')} busy={acting && actingAction === 'default'}
            disabled={acting || !config.is_enabled}
            title={!config.is_enabled ? t('provEnableFirst') : undefined}
            aria-label={`${t('setAsDefault')} ${config.name}`} onClick={onSetDefault} />
        )}

        <RowAction icon={Trash2} label={t('delete')} danger className="ml-auto" disabled={acting}
          aria-label={`${t('delete')} ${config.name}`} onClick={onDelete} />
      </div>
    </div>
  )
}
