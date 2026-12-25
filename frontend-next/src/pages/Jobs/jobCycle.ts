// Where a job stands on its way: source, debrid, destination. Read only from
// what the API gives, both for a row of the list and for the full job.

export type StepState = 'done' | 'now' | 'wait' | 'fail' | 'stop'

export interface CycleSource {
  status: string
  progress: number
  destination_status: string | null
  destination_progress: number
  destination_name: string | null
  destination_profile_name: string | null
  destination_config_id?: string | null
  sent_to_destination?: boolean
}

export interface JobCycle {
  debrid: StepState
  end: StepState
  linksOnly: boolean
  /** Progress of the step under way, when there is one to show. */
  percent: number | null
}

const DEBRID_DONE = new Set(['downloaded', 'ready', 'partially_ready', 'completed', 'links_only', 'sending', 'sent'])
const DEBRID_UNDER_WAY = new Set(['started', 'starting', 'running', 'downloading', 'source_added', 'waiting_files_selection'])
const SENDING = new Set(['queued', 'sending', 'downloading', 'cancel_requested'])
const SENT = new Set(['sent', 'completed'])

const norm = (value: unknown) => String(value ?? '').trim().toLowerCase()

function steps(job: CycleSource, linksOnly: boolean): [StepState, StepState] {
  const status = norm(job.status)
  const destination = norm(job.destination_status)
  // A destination that was tried means the debrid step is over. A new attempt
  // under way, or a failed one, says more than an earlier successful send.
  if (SENDING.has(destination)) return ['done', 'now']
  if (destination === 'failed' || status === 'destination_error') return ['done', 'fail']
  if (job.sent_to_destination || SENT.has(destination) || status === 'sent') return ['done', 'done']
  if (status === 'failed' || status === 'provider_error') return ['fail', 'wait']
  if (status === 'cancelled' || status === 'cancel_requested') return ['stop', 'wait']
  if (status === 'sending') return ['done', 'now']
  if (DEBRID_DONE.has(status)) return ['done', destination === 'cancelled' ? 'stop' : linksOnly ? 'done' : 'wait']
  return [DEBRID_UNDER_WAY.has(status) ? 'now' : 'wait', 'wait']
}

export function jobCycle(job: CycleSource): JobCycle {
  const linksOnly = !(job.destination_config_id || job.destination_name || job.destination_profile_name)
  const [debrid, end] = steps(job, linksOnly)
  let percent: number | null = null
  if (end === 'now') percent = job.destination_progress || null
  else if (debrid === 'now' && norm(job.status) !== 'waiting_files_selection') percent = job.progress ?? 0
  return { debrid, end, linksOnly, percent }
}
