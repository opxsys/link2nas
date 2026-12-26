import { useState } from 'react'
import { createJobFromProwlarr, type ProwlarrSearchResult } from '@/api/prowlarr'
import { refusal, type ItemState } from '@/lib/submission'

export type AddOutcome =
  | { state: 'loading' }
  | { state: ItemState; jobId?: string; error?: string }

/** What became of each result that was added, said with the states of a submission. */
export function useProwlarrAdd() {
  const [outcomes, setOutcomes] = useState<Map<string, AddOutcome>>(new Map())
  const set = (id: string, outcome: AddOutcome) => setOutcomes((prev) => new Map(prev).set(id, outcome))

  async function add(result: ProwlarrSearchResult) {
    set(result.result_id, { state: 'loading' })
    try {
      const job = await createJobFromProwlarr({ result_id: result.result_id })
      set(result.result_id, job.started
        ? { state: 'created', jobId: job.id }
        : { state: 'notStarted', jobId: job.id, error: job.start_error })
    } catch (err) {
      set(result.result_id, refusal(err))
    }
  }

  return { outcomes, add }
}
