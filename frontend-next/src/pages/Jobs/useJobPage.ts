import { useRef, useState } from 'react'
import { useI18n } from '@/i18n'
import { jobWords } from '@/lib/serverMessages/jobs'
import { listJobPage } from '@/api/jobs'
import { ApiError } from '@/api/client'
import { keepUnchanged } from '@/lib/keepUnchanged'
import { superseded } from '@/lib/polling/poller'
import { usePoller } from '@/lib/polling/usePoller'
import type { PollReason } from '@/lib/polling/poller'
import type { JobPage } from '@/api/jobs'

/**
 * One page of the list. A new request cancels the one in flight, so an answer
 * to an older search, filter or page is never shown. The previous rows stay on
 * screen until the new ones arrive.
 */
export function useJobPage(apiQuery: string | null, onPage: (page: JobPage, reason: PollReason) => void) {
  const { t, lang } = useI18n()
  const [result, setResult] = useState<{ key: string; page: JobPage } | null>(null)
  const [failure, setFailure] = useState<{ key: string; message: string } | null>(null)
  const listener = useRef(onPage)
  listener.current = onPage

  const refresh = usePoller(async (signal, reason) => {
    const key = apiQuery as string // the poller only runs with a query
    if (reason === 'start' || reason === 'manual') setFailure(null)
    try {
      const page = await listJobPage(key, signal)
      signal.throwIfAborted()
      setResult((previous) => {
        const shared = keepUnchanged(previous?.page, page)
        return previous?.key === key && previous.page === shared ? previous : { key, page: shared }
      })
      setFailure(null)
      listener.current(page, reason)
      return { active: page.active }
    } catch (err) {
      // A background failure keeps what is on screen.
      if (!superseded(signal) && (reason === 'start' || reason === 'manual')) {
        setFailure({ key, message: err instanceof ApiError ? jobWords(err.message, lang, t('jobsLoadFailed')) : t('jobsLoadFailed') })
      }
      throw err
    }
  }, apiQuery)

  const failed = failure !== null && failure.key === apiQuery
  // After a failed load, the rows of another query would be misleading.
  const current = failed && result?.key !== apiQuery ? null : result

  return {
    data: current?.page ?? null,
    /** True when `data` answers the current query. */
    upToDate: current !== null && current.key === apiQuery,
    error: failed ? failure.message : null,
    refresh,
  }
}
