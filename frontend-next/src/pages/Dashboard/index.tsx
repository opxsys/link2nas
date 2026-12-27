import { AlertCircle, RefreshCw } from 'lucide-react'
import PageHeader from '@/components/layout/PageHeader'
import { Button } from '@/components/ui/button'
import DropField from './DropField'
import FirstSteps from './FirstSteps'
import DashboardMetrics from './DashboardMetrics'
import DashboardRecentJobs from './DashboardRecentJobs'
import DashboardDefaultConfig from './DashboardDefaultConfig'
import DashboardStorage from './DashboardStorage'
import { useDashboardData } from './useDashboardData'
import { useI18n } from '@/i18n'

export default function Dashboard() {
  const data = useDashboardData()
  const { t } = useI18n()
  // Nothing can be sent without a provider: the page says what is left to do.
  const firstRun = data.providers !== null && !data.providers.some((provider) => provider.is_enabled)
  const noJobs = data.recentJobs !== null && data.recentJobs.length === 0

  return (
    <div className="mx-auto w-full max-w-4xl">
      <PageHeader title={t('navDashboard')} />

      {data.error && (
        <div role="alert" className="mb-4 flex items-start gap-3 rounded-md border border-destructive/30 bg-destructive-soft px-4 py-3 text-sm text-destructive">
          <AlertCircle size={16} aria-hidden="true" className="mt-0.5 shrink-0" />
          <span className="flex-1">{data.error}</span>
          <Button size="sm" variant="outline" onClick={data.refresh} className="shrink-0">
            <RefreshCw size={12} aria-hidden="true" /> {t('retry')}
          </Button>
        </div>
      )}

      <div className="flex flex-col gap-4">
        {firstRun ? (
          <FirstSteps hasDestination={Boolean(data.destinations?.some((destination) => destination.is_enabled))} />
        ) : (
          <DropField providers={data.providers} destinations={data.destinations} onSent={data.refreshJobs} />
        )}
        {/* On a first run there is nothing to count; jobs from before stay listed. */}
        {!(firstRun && noJobs) && (
          <>
            <DashboardMetrics controlCenter={data.controlCenter} dayCounts={data.dayCounts} loading={data.loading} />
            <DashboardRecentJobs jobs={data.recentJobs} loading={data.loading} />
          </>
        )}
        {!firstRun && (
          <DashboardDefaultConfig providers={data.providers} destinations={data.destinations} loading={data.loading} />
        )}
        {data.canViewStorage && <DashboardStorage disk={data.maintenance?.disk ?? null} loading={data.loading} />}
      </div>
    </div>
  )
}
