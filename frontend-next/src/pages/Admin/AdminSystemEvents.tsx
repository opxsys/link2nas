import { useState, useEffect, useCallback } from 'react'
import { AlertCircle, AlertTriangle, Info, Loader2, RefreshCw, XCircle } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import Loading from '@/components/common/Loading'
import ServerError from '@/components/common/ServerError'
import { Button } from '@/components/ui/button'
import { listNotificationEvents } from '@/api/admin-notifications'
import type { AdminNotificationEvent, NotificationEventStatus, SystemEventSeverity } from './admin.types'
import { isSystemNotificationEvent } from '@/lib/notification-filters'
import { formatDateTime } from '@/lib/formatDate'
import { useEventWords } from '@/lib/serverMessages/useEventWords'
import { useI18n } from '@/i18n'
import type { TranslationKey } from '@/i18n'
import { FIELD } from '@/components/ui/field'
import { cn } from '@/lib/utils'

const SEV: Record<SystemEventSeverity, { Icon: LucideIcon; color: string; labelKey: TranslationKey }> = {
  critical: { Icon: XCircle, color: 'text-destructive', labelKey: 'sevCritical' },
  error: { Icon: AlertCircle, color: 'text-destructive', labelKey: 'sevError' },
  warning: { Icon: AlertTriangle, color: 'text-warning', labelKey: 'sevWarning' },
  info: { Icon: Info, color: 'text-primary', labelKey: 'sevInfo' },
}

const STATUS_BADGE: Record<NotificationEventStatus, string> = {
  sent: 'border-success/30 bg-success-soft text-success',
  failed: 'border-destructive/30 bg-destructive-soft text-destructive',
  retrying: 'border-warning/30 bg-warning-soft text-warning',
  pending: 'border-border bg-muted text-muted-foreground',
  processing: 'border-primary/30 bg-primary-soft text-primary',
  expired: 'border-border bg-muted text-muted-foreground',
  ignored: 'border-border bg-muted text-muted-foreground',
}

const FILTERS = ['all', 'pending', 'sent', 'failed', 'retrying', 'ignored', 'processing', 'expired'] as const
const LIMITS = [25, 50, 100, 200]

function EventItem({ ev }: { ev: AdminNotificationEvent }) {
  const { t, lang } = useI18n()
  const { words, type, status } = useEventWords()
  const sev = SEV[ev.severity] ?? SEV.info
  const date = (iso: string | null | undefined) => formatDateTime(iso, lang) ?? '—'
  const title = words(ev.title)
  const message = ev.message && ev.message !== ev.title ? words(ev.message) : null
  return (
    <li className="flex items-start gap-3 py-3">
      <span className={cn('mt-0.5 shrink-0', sev.color)}>
        <sev.Icon size={13} aria-hidden="true" />
        <span className="sr-only">{t(sev.labelKey)}</span>
      </span>
      <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className="text-xs text-muted-foreground">{type(ev.type)}</span>
          <span className={cn('inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium', STATUS_BADGE[ev.status])}>
            {status(ev.status)}
          </span>
          {ev.attempts > 1 && (
            <span className="text-xs text-muted-foreground">{ev.attempts}/{ev.max_attempts} {t('adminEvAttempts')}</span>
          )}
        </div>
        <p className="mt-0.5 text-sm font-medium text-foreground">{title}</p>
        {message && message !== title && <p className="mt-0.5 text-xs text-muted-foreground">{message}</p>}
        {ev.last_error && (
          <p className="mt-1 rounded bg-destructive-soft px-2 py-1 text-xs text-destructive">{ev.last_error}</p>
        )}
        <p className="mt-1 text-xs text-muted-foreground">
          {date(ev.created_at)}
          {ev.sent_at && ` · ${t('adminEventSent')} ${date(ev.sent_at)}`}
          {ev.next_retry_at && ` · ${t('adminEventRetry')} ${date(ev.next_retry_at)}`}
        </p>
      </div>
    </li>
  )
}

export default function AdminSystemEvents() {
  const { t } = useI18n()
  const { status } = useEventWords()
  const [events, setEvents] = useState<AdminNotificationEvent[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [statusFilter, setStatusFilter] = useState<NotificationEventStatus | 'all'>('all')
  const [limit, setLimit] = useState(50)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const all = await listNotificationEvents({ limit, status: statusFilter === 'all' ? undefined : statusFilter })
      setEvents(all.filter(isSystemNotificationEvent))
    } catch (err) {
      setError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }, [statusFilter, limit])

  useEffect(() => { load() }, [load])

  const filterLabel = (key: (typeof FILTERS)[number]) => (key === 'all' ? t('adminEvAll') : status(key))

  return (
    <SectionCard
      title={t('adminEventsTitle')}
      description={t('adminEventsDesc')}
      actions={
        <Button size="sm" variant="outline" className="gap-1.5" onClick={load} disabled={loading}>
          {loading
            ? <Loader2 size={13} className="animate-spin" aria-hidden="true" />
            : <RefreshCw size={13} aria-hidden="true" />}
          {t('refresh')}
        </Button>
      }
    >
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <div className="flex flex-wrap gap-1.5">
          {FILTERS.map((key) => (
            <Button key={key} size="sm"
              variant={statusFilter === key ? 'selected' : 'outline'}
              aria-pressed={statusFilter === key}
              onClick={() => setStatusFilter(key)}>
              {filterLabel(key)}
            </Button>
          ))}
        </div>
        <label className="ml-auto flex items-center gap-1.5 text-xs text-muted-foreground">
          {t('adminEventsLimit')}
          <select value={limit} onChange={(e) => setLimit(Number(e.target.value))} className={cn(FIELD, 'w-auto')}>
            {LIMITS.map((l) => <option key={l} value={l}>{l}</option>)}
          </select>
        </label>
      </div>

      {loading && <Loading label={t('adminLoadingEvents')} />}

      {error !== null && !loading && (
        <ServerError raw={error} fallback={t('adminLoadEventsFailed')}>
          <Button size="sm" variant="outline" onClick={load}>{t('retry')}</Button>
        </ServerError>
      )}

      {!loading && error === null && events.length === 0 && (
        <p className="py-6 text-sm text-muted-foreground">
          {t('adminNoEvents')}
          {statusFilter !== 'all' && ` ${t('adminEventsWithStatus')} « ${status(statusFilter)} »`}.
        </p>
      )}

      {!loading && error === null && events.length > 0 && (
        <ul className="divide-y divide-border">
          {events.map((ev) => <EventItem key={ev.id} ev={ev} />)}
        </ul>
      )}
    </SectionCard>
  )
}
