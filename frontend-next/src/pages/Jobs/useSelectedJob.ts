import { useCallback, useEffect, useRef, useState } from 'react'
import { useI18n } from '@/i18n'
import { jobWords } from '@/lib/serverMessages/jobs'
import { getJob } from '@/api/jobs'
import { ApiError } from '@/api/client'
import { keepUnchanged } from '@/lib/keepUnchanged'
import { IDLE_MS, REQUEST_TIMEOUT_MS } from '@/lib/polling/poller'
import { needsDetail } from './selectedJob.utils'
import type { JobPage, RealJob } from '@/api/jobs'

/**
 * The job shown in the side panel. It stays selected whatever page, search or
 * filter the list shows; its details always come from GET /api/v2/jobs/<id>.
 */
export function useSelectedJob() {
  const { t, lang } = useI18n()
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null)
  const [detail, setDetail] = useState<RealJob | null>(null)
  const [detailError, setDetailError] = useState<string | null>(null)

  const idRef = useRef<string | null>(null)
  const detailRef = useRef<RealJob | null>(null)
  const sequence = useRef(0)
  const applied = useRef(0)
  const request = useRef<{ id: string; controller: AbortController } | null>(null)
  const page = useRef<JobPage | null>(null)
  /** The selected job's row as last listed ('' when not on the page). */
  const row = useRef('')
  const fetchedAt = useRef(0)

  const rowOf = (id: string) => {
    const item = page.current?.items.find((job) => job.id === id)
    return item ? JSON.stringify(item) : ''
  }

  const show = useCallback((job: RealJob | null) => {
    detailRef.current = job && keepUnchanged(detailRef.current, job)
    setDetail(detailRef.current)
  }, [])

  const setId = useCallback((id: string | null) => {
    request.current?.controller.abort()
    request.current = null
    idRef.current = id
    row.current = id ? rowOf(id) : ''
    applied.current = ++sequence.current // answers asked before are stale
    setSelectedJobId(id)
    show(null)
    setDetailError(null)
  }, [show])

  const fetchDetail = useCallback(async (id: string) => {
    if (request.current?.id === id) return // one request at a time
    const controller = new AbortController()
    request.current = { id, controller }
    const timeout = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS)
    const order = ++sequence.current
    const stale = () => idRef.current !== id || order < applied.current
    try {
      const job = await getJob(id, controller.signal)
      if (stale()) return
      applied.current = order
      fetchedAt.current = Date.now()
      show(job)
      setDetailError(null)
    } catch (err) {
      if (stale()) return
      if (err instanceof ApiError && err.status === 404) setId(null) // deleted elsewhere
      else if (!detailRef.current) setDetailError(err instanceof ApiError ? jobWords(err.message, lang, t('detailsLoadFailed')) : t('detailsLoadFailed'))
    } finally {
      window.clearTimeout(timeout)
      if (request.current?.controller === controller) request.current = null
    }
  }, [setId, show]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => () => request.current?.controller.abort(), [])

  /** After each list answer: reload the panel only if it may be out of date. */
  const sync = useCallback((latest: JobPage, force: boolean) => {
    page.current = latest
    const id = idRef.current
    if (!id) return
    const listed = rowOf(id)
    const changed = listed !== row.current
    row.current = listed
    // Off the page, nothing tells about changes: look again at the slow pace.
    const unseen = !listed && Date.now() - fetchedAt.current >= IDLE_MS
    if (force || changed || unseen || needsDetail(detailRef.current)) void fetchDetail(id)
  }, [fetchDetail])

  const selectJob = useCallback(async (id: string) => {
    if (idRef.current === id) {
      setId(null)
      return
    }
    setId(id)
    await fetchDetail(id)
  }, [setId, fetchDetail])

  /** Shows a job received from an action, without asking for it again. */
  const showJob = useCallback((job: RealJob) => {
    if (idRef.current !== job.id) setId(job.id)
    applied.current = ++sequence.current
    fetchedAt.current = Date.now()
    show(job)
  }, [setId, show])

  return {
    selectedJobId,
    selectedJob: detail && detail.id === selectedJobId ? detail : null,
    detailError,
    selectedIdRef: idRef,
    sync,
    selectJob,
    showJob,
    clearSelection: useCallback(() => setId(null), [setId]),
  }
}
