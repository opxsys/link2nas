import { useState, useEffect, useCallback } from 'react'
import { getControlCenter } from '@/api/system'
import { getMaintenanceStatus } from '@/api/admin-maintenance'
import { listProviderConfigs } from '@/api/provider-configs'
import { listDestinationConfigs } from '@/api/destination-configs'
import { ApiError } from '@/api/client'
import { useI18n } from '@/i18n'
import { useMagnetJobs } from '@/lib/magnetChannel'
import { keepUnchanged } from '@/lib/keepUnchanged'
import { superseded } from '@/lib/polling/poller'
import { usePoller } from '@/lib/polling/usePoller'
import { fetchDayCounts, fetchRecentJobs } from './dashboard.api'
import type { ControlCenter } from '@/api/system'
import type { JobListItem } from '@/api/jobs'
import type { MaintenanceStatus } from '@/pages/Admin/admin.types'
import type { ProviderConfig } from '@/api/provider-configs'
import type { DestinationConfig } from '@/api/destination-configs'

export interface DashboardState {
  controlCenter: ControlCenter | null
  recentJobs: JobListItem[] | null
  dayCounts: { completed: number; failed: number } | null
  maintenance: MaintenanceStatus | null
  providers: ProviderConfig[] | null
  destinations: DestinationConfig[] | null
  loading: boolean
  error: string | null
  canViewStorage: boolean
  refresh: () => void
  /** The jobs and counts alone, after something was sent. */
  refreshJobs: () => void
}

async function fetchMaintenance(): Promise<{ data: MaintenanceStatus | null; canView: boolean }> {
  try {
    return { data: await getMaintenanceStatus(), canView: true }
  } catch (err) {
    const forbidden = err instanceof ApiError && (err.status === 401 || err.status === 403)
    return { data: null, canView: !forbidden }
  }
}

export function useDashboardData(): DashboardState {
  const { t } = useI18n()
  const [controlCenter, setControlCenter] = useState<ControlCenter | null>(null)
  const [recentJobs, setRecentJobs] = useState<JobListItem[] | null>(null)
  const [dayCounts, setDayCounts] = useState<DashboardState['dayCounts']>(null)
  const [maintenance, setMaintenance] = useState<MaintenanceStatus | null>(null)
  const [providers, setProviders] = useState<ProviderConfig[] | null>(null)
  const [destinations, setDestinations] = useState<DestinationConfig[] | null>(null)
  const [settled, setSettled] = useState({ config: false, jobs: false })
  const [error, setError] = useState<string | null>(null)
  const [canViewStorage, setCanViewStorage] = useState(false)

  // Read once: these change from the settings pages, not by themselves.
  const loadConfig = useCallback(async () => {
    const [maint, provs, dests] = await Promise.all([
      fetchMaintenance(),
      listProviderConfigs().catch(() => null),
      listDestinationConfigs().catch(() => null),
    ])
    setMaintenance(maint.data)
    setCanViewStorage(maint.canView)
    setProviders(provs)
    setDestinations(dests)
    setSettled((previous) => ({ ...previous, config: true }))
  }, [])
  useEffect(() => { void loadConfig() }, [loadConfig])

  const refreshJobs = usePoller(async (signal, reason) => {
    try {
      const [cc, recent, day] = await Promise.all([
        getControlCenter(signal), fetchRecentJobs(signal), fetchDayCounts(signal),
      ])
      signal.throwIfAborted()
      // The time of the answer is not shown: alone, it is not a change.
      setControlCenter((previous) =>
        keepUnchanged(previous, { ...cc, generated_at: previous?.generated_at ?? cc.generated_at }))
      setRecentJobs((previous) => keepUnchanged(previous, recent.items))
      setDayCounts((previous) => keepUnchanged(previous, day.counts))
      setError(null)
      setSettled((previous) => (previous.jobs ? previous : { ...previous, jobs: true }))
      return { active: recent.active, maxDelayMs: day.msUntilTomorrow }
    } catch (err) {
      // 401 → client.ts already cleared the token and dispatched auth-expired;
      // ProtectedRoute will redirect to login, no need to show a banner.
      const isAuthError = err instanceof ApiError && err.status === 401
      if (!superseded(signal) && (reason === 'start' || reason === 'manual')) {
        if (!isAuthError) setError(t('dashboardLoadFailed'))
        setSettled((previous) => ({ ...previous, jobs: true }))
      }
      throw err
    }
  }, 'dashboard')

  useMagnetJobs(() => { void refreshJobs('sync') })

  const reloadJobs = useCallback(() => { void refreshJobs('manual') }, [refreshJobs])

  const refresh = useCallback(() => {
    void loadConfig()
    void refreshJobs('manual')
  }, [loadConfig, refreshJobs])

  return {
    controlCenter, recentJobs, dayCounts, maintenance, providers, destinations,
    loading: !(settled.config && settled.jobs), error, canViewStorage, refresh, refreshJobs: reloadJobs,
  }
}
