import { useCallback, useRef } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useMe } from '@/lib/useMe'
import { DEFAULT_PAGE_SIZE, parsePageSize, parseQuery, toSearchParams } from './jobsQuery'
import { readPageSize, storePageSize } from './pageSize'
import type { JobsQuery } from './jobsQuery'

/**
 * The query lives in the URL. `ready` is false while the user's preferred page
 * size is still unknown, so that the list is not loaded twice.
 */
export function useJobsQuery() {
  const [params, setParams] = useSearchParams()
  const { me, loading } = useMe()
  const stored = me ? readPageSize(me.id) : null
  const query = parseQuery(params, stored ?? DEFAULT_PAGE_SIZE)
  const ready = !loading || parsePageSize(params.get('per_page')) !== null

  const latest = useRef({ query, userId: me?.id })
  latest.current = { query, userId: me?.id }

  /** Any change goes back to the first page, unless it is the page itself. */
  const setQuery = useCallback((patch: Partial<JobsQuery>, options?: { replace?: boolean }) => {
    const { query: current, userId } = latest.current
    if (patch.perPage !== undefined && userId) storePageSize(userId, patch.perPage)
    setParams(toSearchParams({ ...current, page: 1, ...patch }), { replace: options?.replace })
  }, [setParams])

  return { query, ready, setQuery }
}
