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

/** The last updated jobs, and whether any job of the user is moving. */
export async function fetchRecentJobs(signal?: AbortSignal): Promise<{ items: JobListItem[]; active: boolean }> {
  const page = await listJobPage(RECENT_QUERY, signal)
  return { items: page.items.slice(0, RECENT_LIMIT), active: page.active }
}

export async function fetchDayCounts(signal?: AbortSignal) {
  const { since, until } = localDayBounds()
  const counts = await getJobDayCounts(since, until, signal)
  // The counters start over at midnight: ask again then.
  return { counts, msUntilTomorrow: Math.max(Date.parse(until) - Date.now(), 0) + 500 }
}
