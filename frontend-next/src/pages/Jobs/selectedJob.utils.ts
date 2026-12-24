import type { RealJob } from '@/api/jobs'

const PROGRESSING = new Set([
  'queued', 'waiting', 'starting', 'running', 'started', 'source_added',
  'downloading', 'downloaded', 'sending', 'cancel_requested',
])
const DESTINATION_PROGRESSING = new Set(['queued', 'sending', 'downloading', 'cancel_requested'])

const normalize = (value: unknown) => String(value ?? '').trim().toLowerCase()

/** True while the details may change without the list showing it. */
export function needsDetail(job: RealJob | null): boolean {
  if (!job) return true
  return PROGRESSING.has(normalize(job.status)) || DESTINATION_PROGRESSING.has(normalize(job.destination_status))
}
