import { useState, useEffect, useCallback, useRef } from 'react'
import { getControlCenter } from '@/api/system'
import { fetchDayCounts, fetchRecentJobs } from './dashboard.api'
import { getMaintenanceStatus } from '@/api/admin-maintenance'
import { listProviderConfigs } from '@/api/provider-configs'
import { listDestinationConfigs } from '@/api/destination-configs'
import { ApiError } from '@/api/client'
import type { ControlCenter } from '@/api/system'
import type { JobListItem } from '@/api/jobs'
import type { MaintenanceStatus } from '@/pages/Admin/admin.types'
import type { ProviderConfig } from '@/api/provider-configs'
import type { DestinationConfig } from '@/api/destination-configs'
import { useI18n } from '@/i18n'
import { useMagnetJobs } from '@/lib/magnetChannel'

const POLL_MS = 5_000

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
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [canViewStorage, setCanViewStorage] = useState(false)
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null)

  // Lightweight poll: only refresh frequently-changing data
  const fetchPolled = useCallback(async () => {
    try {
      const [cc, recent, counts] = await Promise.all([getControlCenter(), fetchRecentJobs(), fetchDayCounts()])
      setControlCenter(cc)
      setRecentJobs(recent)
      setDayCounts(counts)
    } catch {
      // Silently ignore poll errors; the initial error banner is enough
    }
  }, [])

  useMagnetJobs(() => { void fetchPolled() })

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [cc, recent, counts, maintResult, provs, dests] = await Promise.all([
        getControlCenter(),
        fetchRecentJobs(),
        fetchDayCounts(),
        fetchMaintenance(),
        listProviderConfigs().catch(() => null),
        listDestinationConfigs().catch(() => null),
      ])
      setControlCenter(cc)
      setRecentJobs(recent)
      setDayCounts(counts)
      setMaintenance(maintResult.data)
      setCanViewStorage(maintResult.canView)
      setProviders(provs)
      setDestinations(dests)
    } catch (err) {
      // 401 → client.ts already cleared the token and dispatched auth-expired;
      // ProtectedRoute will redirect to login, no need to show a banner.
      const isAuthError = err instanceof ApiError && err.status === 401
      if (!isAuthError) {
        setError(t('dashboardLoadFailed'))
      }
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
    timerRef.current = setInterval(() => { void fetchPolled() }, POLL_MS)
    return () => {
      if (timerRef.current !== null) clearInterval(timerRef.current)
    }
  }, [load, fetchPolled])

  return { controlCenter, recentJobs, dayCounts, maintenance, providers, destinations, loading, error, canViewStorage, refresh: load }
}
