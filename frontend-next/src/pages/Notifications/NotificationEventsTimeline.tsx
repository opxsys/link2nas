import { CheckCircle2, XCircle, Clock, RotateCcw, Info, AlertTriangle, MailX, Loader2 } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import Loading from '@/components/common/Loading'
import { formatDateTime } from '@/lib/formatDate'
import { useEventWords } from '@/lib/serverMessages/useEventWords'
import { useI18n, type TranslationKey } from '@/i18n'
import { cn } from '@/lib/utils'
import type { NotificationEvent, NotificationConfig, NotificationSeverity } from './notifications.types'

const SEVERITY: Record<NotificationSeverity, { Icon: LucideIcon; cls: string; labelKey: TranslationKey }> = {
  info: { Icon: Info, cls: 'text-muted-foreground', labelKey: 'sevInfo' },
  warning: { Icon: AlertTriangle, cls: 'text-warning', labelKey: 'sevWarning' },
  error: { Icon: XCircle, cls: 'text-destructive', labelKey: 'sevError' },
  critical: { Icon: AlertTriangle, cls: 'text-destructive', labelKey: 'sevCritical' },
}

const STATUS: Record<string, { Icon: LucideIcon; cls: string; labelKey: TranslationKey }> = {
  failed: { Icon: MailX, cls: 'border-destructive/30 bg-destructive-soft text-destructive', labelKey: 'notifEvFailed' },
  retrying: { Icon: RotateCcw, cls: 'border-warning/30 bg-warning-soft text-warning', labelKey: 'notifEvRetrying' },
  pending: { Icon: Clock, cls: 'border-border bg-muted text-muted-foreground', labelKey: 'notifEvPending' },
  sent: { Icon: CheckCircle2, cls: 'border-success/30 bg-success-soft text-success', labelKey: 'notifEvSent' },
  processing: { Icon: Loader2, cls: 'border-primary/30 bg-primary-soft text-primary', labelKey: 'notifEvProcessing' },
  expired: { Icon: MailX, cls: 'border-border bg-muted text-muted-foreground', labelKey: 'notifEvExpired' },
}

function EventRow({ event, configs }: { event: NotificationEvent; configs: NotificationConfig[] }) {
  const { t, lang } = useI18n()
  const { words } = useEventWords()
  const severity = SEVERITY[event.severity] ?? SEVERITY.info
  const channel = configs.find((c) => c.id === event.triggered_by_config_ids[0])?.name
  const badge = STATUS[event.status]

  return (
    <li className="flex items-start gap-3 py-3">
      <span className={cn('mt-0.5 shrink-0', severity.cls)}>
        <severity.Icon size={15} aria-hidden="true" />
        <span className="sr-only">{t(severity.labelKey)}</span>
      </span>
      <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
        <p className="text-sm font-medium text-foreground">{words(event.title)}</p>
        {event.message && <p className="mt-0.5 text-xs text-muted-foreground">{words(event.message)}</p>}
        <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
          <span>{formatDateTime(event.created_at, lang) ?? '—'}</span>
          {channel && <span>{t('notifVia')} {channel}</span>}
          {badge && (
            <span className={cn('inline-flex items-center gap-1 rounded-full border px-1.5 py-0.5', badge.cls)}>
              <badge.Icon size={10} aria-hidden="true" />
              {t(badge.labelKey)}
            </span>
          )}
        </div>
      </div>
    </li>
  )
}

interface Props {
  events: NotificationEvent[]
  configs: NotificationConfig[]
  loading: boolean
}

export default function NotificationEventsTimeline({ events, configs, loading }: Props) {
  const { t } = useI18n()

  return (
    <SectionCard title={t('notifEventsTitle')} description={t('notifEventsDesc')}>
      {loading && <Loading label={t('notifLoadingEvents')} />}
      {!loading && events.length === 0 && <p className="text-sm text-muted-foreground">{t('notifNoEvents')}</p>}
      {!loading && events.length > 0 && (
        <ul className="divide-y divide-border">
          {events.map((event) => <EventRow key={event.id} event={event} configs={configs} />)}
        </ul>
      )}
    </SectionCard>
  )
}
