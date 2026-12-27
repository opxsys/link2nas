import { useCallback, useEffect, useState } from 'react'
import { useI18n } from '@/i18n'
import { jobWords } from '@/lib/serverMessages/jobs'
import { cloneWithProvider, deleteJob as apiDeleteJob } from '@/api/jobs'
import { listProviderConfigs } from '@/api/provider-configs'
import { ApiError } from '@/api/client'
import { runJobAction } from './jobActions'
import { NO_FILTERS, toApiQuery } from './jobsQuery'
import { useJobsQuery } from './useJobsQuery'
import { useJobPage } from './useJobPage'
import { useSelectedJob } from './useSelectedJob'
import type { JobActionPayload } from './jobActions'
import type { ProviderConfig } from '@/api/provider-configs'

export function useJobsState() {
  const { t, lang } = useI18n()
  const { query, ready, setQuery } = useJobsQuery()
  const selection = useSelectedJob()
  const list = useJobPage(ready ? toApiQuery(query) : null, (page, reason) =>
    selection.sync(page, reason === 'manual' || reason === 'resume'))
  const [configuredProviders, setConfiguredProviders] = useState<ProviderConfig[] | null>(null)
  const [actionPending, setActionPending] = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [deletePendingId, setDeletePendingId] = useState<string | null>(null)

  const loadProviders = useCallback(async () => {
    setConfiguredProviders(await listProviderConfigs().catch((): ProviderConfig[] => []))
  }, [])
  useEffect(() => { void loadProviders() }, [loadProviders])

  // The page asked for no longer exists, for example after its last job went away.
  const { data, upToDate } = list
  useEffect(() => {
    if (upToDate && data && data.total > 0 && query.page > data.pages) {
      setQuery({ page: data.pages }, { replace: true })
    }
  }, [upToDate, data, query.page, setQuery])

  async function performAction(action: string, jobId: string, payload?: JobActionPayload) {
    setActionPending(jobId)
    setActionError(null)
    try {
      if (action === 'clone_with_provider') {
        const res = await cloneWithProvider(jobId, {
          provider_config_id: payload?.provider_config_id,
          auto_start: true,
        })
        selection.showJob(res.job)
      } else {
        const updated = await runJobAction(action, jobId, payload, t('missingFileId'))
        if (selection.selectedIdRef.current === updated.id) selection.showJob(updated)
      }
      void list.refresh('sync')
    } catch (err) {
      setActionError(err instanceof ApiError ? jobWords(err.message, lang, t('actionFailed')) : t('actionFailed'))
    } finally {
      setActionPending(null)
    }
  }

  async function confirmDelete(jobId: string) {
    setActionPending(jobId)
    setActionError(null)
    try {
      await apiDeleteJob(jobId)
      if (selection.selectedIdRef.current === jobId) selection.clearSelection()
      await list.refresh('sync')
    } catch (err) {
      setActionError(err instanceof ApiError ? jobWords(err.message, lang, t('deleteFailed')) : t('deleteFailed'))
    } finally {
      setActionPending(null)
      setDeletePendingId(null)
    }
  }

  async function selectJob(id: string) {
    setActionError(null)
    await selection.selectJob(id)
  }

  return {
    ...selection,
    selectJob,
    query, setQuery,
    clearAllFilters: () => setQuery(NO_FILTERS),
    data, upToDate, error: list.error,
    // null = still loading; true/false = loaded
    hasActiveProvider: configuredProviders === null ? null : configuredProviders.some(p => p.is_enabled),
    actionPending, actionError, clearActionError: () => setActionError(null),
    performAction,
    deletePendingId, setDeletePendingId, confirmDelete,
    refresh: async (options?: { silent?: boolean }) => {
      if (!options?.silent) void loadProviders()
      await list.refresh(options?.silent ? 'sync' : 'manual')
    },
  }
}
