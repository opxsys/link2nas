// What the Dashboard needs about jobs: never the whole list.
import { getJobDayCounts, listJobPage } from '@/api/jobs'
import type { JobListItem } from '@/api/jobs'

const RECENT_LIMIT = 10
// The smallest page the API serves.
const RECENT_QUERY = 'sort=updated_at&order=desc&per_page=25'

/**
 * Today in the browser's time zone, as two instants. Built from calendar dates,
 * so a day of 23 or 25 hours keeps its real length.
 */
export function localDayBounds(now: Date = new Date()): { since: string; until: string } {
  const midnight = (offset: number) =>
    new Date(now.getFullYear(), now.getMonth(), now.getDate() + offset).toISOString()
  return { since: midnight(0), until: midnight(1) }
}

export async function fetchRecentJobs(): Promise<JobListItem[]> {
  return (await listJobPage(RECENT_QUERY)).items.slice(0, RECENT_LIMIT)
}

export function fetchDayCounts() {
  const { since, until } = localDayBounds()
  return getJobDayCounts(since, until)
}
