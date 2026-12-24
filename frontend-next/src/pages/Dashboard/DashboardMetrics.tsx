import { memo } from 'react'
import { Activity, Clock, CircleCheck, CircleX } from 'lucide-react'
import MetricCard from '@/components/common/MetricCard'
import { useI18n } from '@/i18n'
import type { ControlCenter } from '@/api/system'

interface Props {
  controlCenter: ControlCenter | null
  dayCounts: { completed: number; failed: number } | null
  loading: boolean
}

const ACTIVE_STATUSES = [
  'created', 'queued', 'waiting', 'starting', 'running',
  'downloading', 'sending', 'cancel_requested',
]

function DashboardMetrics({ controlCenter, dayCounts, loading }: Props) {
  const { t } = useI18n()
  const sc = controlCenter?.status_counts ?? {}
  const activeJobs  = ACTIVE_STATUSES.reduce((sum, s) => sum + (sc[s] ?? 0), 0)
  // queued + waiting only — created is already counted in activeJobs, so omit to avoid double-counting
  const waitingJobs = (sc.queued ?? 0) + (sc.waiting ?? 0)
  // Counted by the server over the browser's day: completion date, or last update of a failed job.
  const completedToday = dayCounts?.completed ?? 0
  const failedToday    = dayCounts?.failed ?? 0

  const fmt = (n: number) => loading ? '—' : n

  return (
    <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
      <MetricCard
        label={t('dashActiveJobs')}
        value={fmt(activeJobs)}
        icon={Activity}
        description={t('dashRunningNow')}
        iconClassName="bg-blue-100 text-blue-700 dark:bg-blue-900/30 dark:text-blue-400"
      />
      <MetricCard
        label={t('dashWaiting')}
        value={fmt(waitingJobs)}
        icon={Clock}
        description={t('dashQueued')}
        iconClassName="bg-yellow-100 text-yellow-700 dark:bg-yellow-900/30 dark:text-yellow-400"
      />
      <MetricCard
        label={t('dashCompletedToday')}
        value={fmt(completedToday)}
        icon={CircleCheck}
        description={t('dashSinceMidnight')}
        iconClassName="bg-emerald-100 text-emerald-700 dark:bg-emerald-900/30 dark:text-emerald-400"
      />
      <MetricCard
        label={t('dashFailedToday')}
        value={fmt(failedToday)}
        icon={CircleX}
        description={t('dashSinceMidnight')}
        iconClassName="bg-red-100 text-red-700 dark:bg-red-900/30 dark:text-red-400"
      />
    </div>
  )
}

export default memo(DashboardMetrics)
