import { AlertCircle, RefreshCw } from 'lucide-react'
import PageHeader from '@/components/layout/PageHeader'
import { Button } from '@/components/ui/button'
import DashboardMetrics from './DashboardMetrics'
import DashboardConfigGrid from './DashboardConfigGrid'
import DashboardRecentJobs from './DashboardRecentJobs'
import { useDashboardData } from './useDashboardData'
import { useI18n } from '@/i18n'

export default function Dashboard() {
  const data = useDashboardData()
  const { t } = useI18n()

  return (
    <>
      <PageHeader title={t('navDashboard')} description={t('dashboardDesc')} />

      {data.error && (
        <div className="mb-4 flex items-start gap-3 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700 dark:border-red-800 dark:bg-red-950 dark:text-red-400">
          <AlertCircle size={16} className="mt-0.5 shrink-0" />
          <span className="flex-1">{data.error}</span>
          <Button size="sm" variant="outline" onClick={data.refresh} className="shrink-0 h-7 text-xs">
            <RefreshCw size={12} /> {t('retry')}
          </Button>
        </div>
      )}

      <div className="space-y-6">
        <DashboardMetrics
          controlCenter={data.controlCenter}
          dayCounts={data.dayCounts}
          loading={data.loading}
        />
        <DashboardConfigGrid
          providers={data.providers}
          destinations={data.destinations}
          disk={data.maintenance?.disk ?? null}
          loading={data.loading}
          canViewStorage={data.canViewStorage}
        />
        <DashboardRecentJobs jobs={data.recentJobs} loading={data.loading} />
      </div>
    </>
  )
}
