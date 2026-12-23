// Preference: rows per page. Stored per browser and per user.
import { parsePageSize } from './jobsQuery'

const key = (userId: string) => `link2nas_jobs_per_page:${userId}`

export function readPageSize(userId: string): number | null {
  try {
    return parsePageSize(localStorage.getItem(key(userId)))
  } catch {
    return null
  }
}

export function storePageSize(userId: string, size: number): void {
  try {
    localStorage.setItem(key(userId), String(size))
  } catch {
    /* storage unavailable: the URL still carries the size */
  }
}
