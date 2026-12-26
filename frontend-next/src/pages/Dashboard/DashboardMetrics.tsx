// Four counts, compact, each leading to the matching jobs.
import { memo } from 'react'
import { Link } from 'react-router-dom'
import { Activity, Clock, CircleCheck, CircleX } from 'lucide-react'
import { cn } from '@/lib/utils'
import { useI18n } from '@/i18n'
import type { ControlCenter } from '@/api/system'
import { statusLabelKey } from '@/components/status/StatusBadge'

interface Props {
  controlCenter: ControlCenter | null
  dayCounts: { completed: number; failed: number } | null
  loading: boolean
}

const ACTIVE_STATUSES = [
  'created', 'queued', 'waiting', 'starting', 'running',
  'downloading', 'sending', 'cancel_requested',
]
const WAITING_STATUSES = ['queued', 'waiting']

/**
 * The list filters on one status only: filtered when one status makes the count,
 * otherwise the whole list, last changed first.
 */
export function countLink(statuses: string[], counts: Record<string, number>): string {
  const present = statuses.filter((status) => counts[status])
  return present.length === 1 ? `/jobs?status=${present[0]}&sort=updated_at` : '/jobs?sort=updated_at'
}

function DashboardMetrics({ controlCenter, dayCounts, loading }: Props) {
  const { t } = useI18n()
  const counts = controlCenter?.status_counts ?? {}
  const sum = (statuses: string[]) => statuses.reduce((total, status) => total + (counts[status] ?? 0), 0)

  // What a tile opens is written on it: the list knows neither dates nor several statuses.
  const opens = (statuses: string[]) => {
    const present = statuses.filter((status) => counts[status])
    const key = present.length === 1 ? statusLabelKey(present[0]) : undefined
    return key ? `${t('dashOpens')} ${t(key)}` : t('dashOpensAll')
  }

  // Completed and failed are counted by the server over the browser's day.
  const metrics = [
    { label: t('dashActiveJobs'), value: sum(ACTIVE_STATUSES), to: countLink(ACTIVE_STATUSES, counts), scope: opens(ACTIVE_STATUSES), icon: Activity, tone: 'text-primary' },
    // queued + waiting only: created is already among the active ones.
    { label: t('dashWaiting'), value: sum(WAITING_STATUSES), to: countLink(WAITING_STATUSES, counts), scope: opens(WAITING_STATUSES), icon: Clock, tone: 'text-warning' },
    { label: t('dashCompletedToday'), value: dayCounts?.completed ?? 0, to: '/jobs?status=completed&sort=updated_at', scope: t('dashOpensAllDates'), icon: CircleCheck, tone: 'text-success' },
    { label: t('dashFailedToday'), value: dayCounts?.failed ?? 0, to: '/jobs?status=failed&sort=updated_at', scope: t('dashOpensAllDates'), icon: CircleX, tone: 'text-destructive' },
  ]

  return (
    <ul className="grid grid-cols-2 gap-2 md:grid-cols-4">
      {metrics.map(({ label, value, to, scope, icon: Icon, tone }) => (
        <li key={label}>
          <Link
            to={to}
            className="flex h-full min-h-11 items-center gap-2 rounded-md border border-border bg-card px-3 py-2 hover:bg-muted focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
          >
            <Icon size={16} aria-hidden="true" className={cn('shrink-0', tone)} />
            {/* The label is read first, the number is shown first. */}
            <div className="flex min-w-0 flex-col-reverse">
              <p className="text-xs text-muted-foreground">{label}</p>
              <p className="text-xl font-semibold leading-6 tabular-nums text-foreground">{loading ? '—' : value}</p>
              {!loading && <p className="order-first text-xs text-muted-foreground">{scope}</p>}
            </div>
          </Link>
        </li>
      ))}
    </ul>
  )
}

export default memo(DashboardMetrics)
