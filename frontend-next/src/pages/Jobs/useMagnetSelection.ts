import { useRef } from 'react'
import { isUserBusy, useMagnetJobs } from '@/lib/magnetChannel'
import type { useJobsState } from './useJobsState'

/** Refreshes the list when another tab adds a magnet, and selects it if idle. */
export function useMagnetSelection(state: ReturnType<typeof useJobsState>): void {
  const latest = useRef(state)
  latest.current = state

  useMagnetJobs(async (jobId) => {
    await latest.current.refresh({ silent: true })
    const { selectedJobId, selectJob } = latest.current
    // selectJob toggles. The panel does not depend on the page or the filters,
    // so the new job can be shown without changing them.
    if (selectedJobId === jobId || isUserBusy()) return
    void selectJob(jobId)
  })
}
