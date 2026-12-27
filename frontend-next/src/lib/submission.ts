// Sending links and .torrent files, and saying truthfully what became of each:
// a job that exists is never reported as not created.
import { createBulkJobs, createTorrentJob, type RealJob } from '@/api/jobs'
import { ApiError } from '@/api/client'
// The names are those of the Jobs list: a raw magnet link is never shown.
import { jobName } from '@/pages/Jobs/jobs.types'

export type ItemState =
  | 'created'
  | 'reused'
  /** An existing failed or cancelled job: it is not started again. */
  | 'reusedInactive'
  | 'notStarted'
  | 'notSent'
  | 'failed'
  /** The server refused it: nothing was created. */
  | 'refused'
  /** No reliable answer: the job may or may not exist. */
  | 'unknown'

export interface SubmissionItem {
  key: string
  /** null when the answer is about the whole request. */
  name: string | null
  state: ItemState
  jobId?: string
  error?: string
  /** The .torrent file it came from, kept if nothing was created. */
  file?: File
}

export interface Target {
  providerId: string
  /** Absent: download links only. */
  destinationId?: string
}

// Answers given before anything is written.
const REFUSED = new Set([400, 401, 403, 404, 409, 413, 415, 422, 429])

export function refusal(err: unknown): { state: ItemState; error?: string } {
  if (!(err instanceof ApiError)) return { state: 'unknown' }
  const refused = REFUSED.has(err.status) ||
    (err.status === 503 && /permissions could not be checked/i.test(err.message))
  return { state: refused ? 'refused' : 'unknown', error: err.message }
}

function classify(job: RealJob | null | undefined, reused: boolean, error: string | null) {
  if (!job?.id) return { state: 'refused' as const, error: error ?? undefined }
  const found = { jobId: job.id, error: error ?? job.error_message ?? undefined }
  if (reused) {
    return { ...found, state: ['failed', 'cancelled'].includes(job.status) ? 'reusedInactive' as const : 'reused' as const }
  }
  // Without a start date the provider never took it; with one, a later step failed.
  if (error) return { ...found, state: job.started_at ? 'notSent' as const : 'notStarted' as const }
  if (job.status === 'failed') return { ...found, state: 'failed' as const }
  return { jobId: job.id, state: 'created' as const }
}

export async function submitLinks(text: string, target: Target): Promise<SubmissionItem[]> {
  try {
    const result = await createBulkJobs({
      source_value: text,
      provider_config_id: target.providerId,
      destination_config_id: target.destinationId,
      auto_start: true,
      send_to_destination: Boolean(target.destinationId),
    })
    return result.jobs.map((entry, index) => ({
      key: entry.job?.id ?? `entry-${index}`,
      name: entry.job ? jobName(entry.job) : null,
      ...classify(entry.job, entry.reused, entry.error),
    }))
  } catch (err) {
    return [{ key: 'request', name: null, ...refusal(err) }]
  }
}

/** One request per file, one after the other, as the API expects. */
export async function submitTorrents(files: File[], target: Target): Promise<SubmissionItem[]> {
  const items: SubmissionItem[] = []
  for (const file of files) {
    const item = { key: file.name, name: file.name, file }
    try {
      const result = await createTorrentJob(file, {
        provider_config_id: target.providerId,
        destination_config_id: target.destinationId,
        auto_start: true,
        send_to_destination: Boolean(target.destinationId),
      })
      items.push({ ...item, ...classify(result.job, result.reused, result.error) })
    } catch (err) {
      items.push({ ...item, ...refusal(err) })
    }
  }
  return items
}

/** Whether what was typed or chosen can be cleared: the server holds a job for all of it. */
export const allAccepted = (items: SubmissionItem[]) =>
  items.every((item) => item.state !== 'refused' && item.state !== 'unknown')
