import { useCallback, useEffect, useRef, useState } from 'react'
import { useI18n } from '@/i18n'
import { getJob } from '@/api/jobs'
import { ApiError } from '@/api/client'
import type { JobPage, RealJob } from '@/api/jobs'

/**
 * The job shown in the side panel. It stays selected whatever page, search or
 * filter the list shows; its details always come from GET /api/v2/jobs/<id>.
 */
export function useSelectedJob(listData: JobPage | null) {
  const { t } = useI18n()
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null)
  const [detail, setDetail] = useState<RealJob | null>(null)
  const [detailError, setDetailError] = useState<string | null>(null)

  const idRef = useRef<string | null>(null)
  const sequence = useRef(0)
  const applied = useRef(0)

  const setId = useCallback((id: string | null) => {
    idRef.current = id
    applied.current = ++sequence.current // answers asked before are stale
    setSelectedJobId(id)
    setDetail(null)
    setDetailError(null)
  }, [])

  const fetchDetail = useCallback(async (id: string) => {
    const order = ++sequence.current
    const stale = () => idRef.current !== id || order < applied.current
    try {
      const job = await getJob(id)
      if (stale()) return
      applied.current = order
      setDetail(job)
      setDetailError(null)
    } catch (err) {
      if (stale()) return
      if (err instanceof ApiError && err.status === 404) setId(null) // deleted elsewhere
      else setDetailError(err instanceof ApiError ? err.message : t('detailsLoadFailed'))
    }
  }, [setId]) // eslint-disable-line react-hooks/exhaustive-deps

  // Each new list answer, polling included, refreshes the open panel.
  useEffect(() => {
    if (idRef.current) void fetchDetail(idRef.current)
  }, [listData, fetchDetail])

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
    setDetail(job)
  }, [setId])

  return {
    selectedJobId,
    selectedJob: detail && detail.id === selectedJobId ? detail : null,
    detailError,
    selectedIdRef: idRef,
    selectJob,
    showJob,
    clearSelection: useCallback(() => setId(null), [setId]),
  }
}
