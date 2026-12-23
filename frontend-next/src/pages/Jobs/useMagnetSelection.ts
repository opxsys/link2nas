import { useRef } from 'react'
import { isUserBusy, useMagnetJobs } from '@/lib/magnetChannel'
import type { useJobsState } from './useJobsState'

/** Refreshes the list when another tab adds a magnet, and selects it if idle. */
export function useMagnetSelection(state: ReturnType<typeof useJobsState>): void {
  const latest = useRef(state)
  latest.current = state

  useMagnetJobs(async (jobId) => {
    await latest.current.refresh({ silent: true })
    const { selectedJobId, filters, selectJob } = latest.current
    // selectJob toggles, and a status filter would drop the selection again.
    if (selectedJobId === jobId || filters.status || isUserBusy()) return
    void selectJob(jobId)
  })
}
