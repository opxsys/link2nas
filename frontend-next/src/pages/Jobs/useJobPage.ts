import { useCallback, useEffect, useRef, useState } from 'react'
import { useI18n } from '@/i18n'
import { listJobPage } from '@/api/jobs'
import { ApiError } from '@/api/client'
import type { JobPage } from '@/api/jobs'

const JOBS_POLL_MS = 5000

/**
 * One page of the list. A new request cancels the one in flight, so an answer
 * to an older search, filter or page is never shown. The previous rows stay on
 * screen until the new ones arrive.
 */
export function useJobPage(apiQuery: string | null) {
  const { t } = useI18n()
  const [result, setResult] = useState<{ key: string; page: JobPage } | null>(null)
  const [failure, setFailure] = useState<{ key: string; message: string } | null>(null)
  const request = useRef<AbortController | null>(null)

  const load = useCallback(async (options?: { silent?: boolean }) => {
    if (apiQuery === null) return
    request.current?.abort()
    const controller = new AbortController()
    request.current = controller
    if (!options?.silent) setFailure(null)

    try {
      const page = await listJobPage(apiQuery, controller.signal)
      if (controller.signal.aborted) return
      setResult({ key: apiQuery, page })
      setFailure(null)
    } catch (err) {
      if (controller.signal.aborted || options?.silent) return
      setFailure({ key: apiQuery, message: err instanceof ApiError ? err.message : t('jobsLoadFailed') })
    } finally {
      if (request.current === controller) request.current = null
    }
  }, [apiQuery]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    void load()
    const timer = window.setInterval(() => {
      if (!request.current) void load({ silent: true })
    }, JOBS_POLL_MS)
    return () => {
      window.clearInterval(timer)
      request.current?.abort()
      request.current = null
    }
  }, [load])

  const failed = failure !== null && failure.key === apiQuery
  // After a failed load, the rows of another query would be misleading.
  const current = failed && result?.key !== apiQuery ? null : result

  return {
    data: current?.page ?? null,
    /** True when `data` answers the current query. */
    upToDate: current !== null && current.key === apiQuery,
    error: failed ? failure.message : null,
    load,
  }
}
