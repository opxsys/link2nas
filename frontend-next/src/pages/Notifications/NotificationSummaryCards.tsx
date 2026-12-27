import { useI18n } from '@/i18n'
import { cn } from '@/lib/utils'

interface Props {
  enabledRules: number
  eventsToday: number
  failedDeliveries: number
  pending: number
  loading?: boolean
}

export default function NotificationSummaryCards({ enabledRules, eventsToday, failedDeliveries, pending, loading }: Props) {
  const { t } = useI18n()
  const figures = [
    { label: t('notifEnabledRules'), value: enabledRules, tone: '' },
    { label: t('notifEventsToday'), value: eventsToday, tone: '' },
    { label: t('notifFailedDlv'), value: failedDeliveries, tone: failedDeliveries > 0 ? 'text-destructive' : '' },
    { label: t('notifPending'), value: pending, tone: pending > 0 ? 'text-warning' : '' },
  ]
  return (
    <dl className="grid grid-cols-2 gap-x-4 gap-y-3 rounded-lg border border-border bg-card px-4 py-3 sm:grid-cols-4">
      {figures.map(({ label, value, tone }) => (
        <div key={label} className="flex flex-col-reverse">
          <dt className="text-xs text-muted-foreground">{label}</dt>
          <dd className={cn('text-xl font-semibold text-foreground', tone)}>{loading ? '…' : value}</dd>
        </div>
      ))}
    </dl>
  )
}
