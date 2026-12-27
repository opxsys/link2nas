import { useState, useEffect, useCallback } from 'react'
import { RefreshCw } from 'lucide-react'
import Loading from '@/components/common/Loading'
import ServerError from '@/components/common/ServerError'
import DashboardStorage from '@/pages/Dashboard/DashboardStorage'
import { formatDateTime } from '@/lib/formatDate'
import PageHeader from '@/components/layout/PageHeader'
import { Button } from '@/components/ui/button'
import MaintenanceHealth from './MaintenanceHealth'
import MaintenanceInfo from './MaintenanceInfo'
import MaintenanceDirs from './MaintenanceDirs'
import { getMaintenanceStatus } from '@/api/admin-maintenance'
import type { MaintenanceStatus } from '@/pages/Admin/admin.types'
import { useI18n } from '@/i18n'

export default function Maintenance() {
  const { t, lang } = useI18n()
  const [status, setStatus] = useState<MaintenanceStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      setStatus(await getMaintenanceStatus())
    } catch (err) {
      setError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  return (
    <>
      <PageHeader
        title={t('maintTitle')}
        description={t('maintDesc')}
      />
      <div className="space-y-6">
        {loading && <Loading label={t('maintLoadingStatus')} />}
        {error !== null && (
          <ServerError raw={error} fallback={t('maintLoadFailed')}>
            <Button size="sm" variant="outline" onClick={load}>{t('retry')}</Button>
          </ServerError>
        )}
        {status && (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-muted-foreground">
                {t('maintCheckedAt')} {formatDateTime(status.generated_at, lang)}
              </span>
              <Button size="sm" variant="outline" onClick={load}>
                <RefreshCw size={13} className="mr-1.5" aria-hidden="true" />
                {t('refresh')}
              </Button>
            </div>
            <MaintenanceHealth status={status} />
            <DashboardStorage disk={status.disk} loading={false} />
            <div className="grid grid-cols-1 items-start gap-6 xl:grid-cols-2">
              <MaintenanceInfo status={status} />
              <MaintenanceDirs status={status} />
            </div>
          </>
        )}
      </div>
    </>
  )
}
