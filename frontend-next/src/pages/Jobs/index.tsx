import { useState, useEffect } from 'react'
import { useLocation, useNavigate, Link } from 'react-router-dom'
import { AlertCircle, Info } from 'lucide-react'
import PageHeader from '@/components/layout/PageHeader'
import { useI18n } from '@/i18n'
import { useJobsState } from './useJobsState'
import { useMagnetSelection } from './useMagnetSelection'
import JobsToolbar from './JobsToolbar'
import JobsTable from './JobsTable'
import JobDetailsSheet from './JobDetailsSheet'
import JobDeleteModal from './JobDeleteModal'
import JobDetailsPlaceholder from './JobDetailsPlaceholder'
import JobsPagination from './JobsPagination'
import { hasFilters } from './jobsQuery'
import { usePanelFocus } from './usePanelFocus'
import { useStableCallback } from '@/lib/useStableCallback'

export default function Jobs() {
  const { t } = useI18n()
  const state = useJobsState()
  useMagnetSelection(state)
  const panel = usePanelFocus(state.selectedJobId, state.clearSelection)
  const select = useStableCallback((id: string, fromKeyboard: boolean) => {
    panel.opening(fromKeyboard)
    void state.selectJob(id)
  })
  const act = useStableCallback(state.performAction)
  const askDelete = useStableCallback(state.setDeletePendingId)
  const dismissError = useStableCallback(state.clearActionError)
  const location = useLocation()
  const navigate = useNavigate()
  const [notice, setNotice] = useState<string | null>(null)

  useEffect(() => {
    const ls = (location.state as { notice?: string; selectedJobId?: string } | null)
    const n = ls?.notice ?? null
    const sid = ls?.selectedJobId ?? null
    if (n) setNotice(n)
    if (n || sid) navigate(location.pathname + location.search, { replace: true, state: null })
    if (sid) void state.selectJob(sid)
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  const deletePendingJob = state.deletePendingId === state.selectedJob?.id ? state.selectedJob : null
  const { data, query, setQuery } = state

  return (
    <>
      <PageHeader title={t('navJobs')} description={t('jobsDesc')} />

      {notice === 'no-active-provider' && (
        <div className="mb-4 flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-300">
          <Info size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
          <span>
            {t('jobsNoActiveProvider')}{' '}
            <Link to="/settings?section=providers" className="font-medium underline underline-offset-2 hover:no-underline">
              {t('addEnableProvider')}
            </Link>
            {' '}{t('beforeCreatingJobs')}
          </span>
        </div>
      )}

      {(notice === 'magnet-created' || notice === 'magnet-reused' || notice === 'magnet-job-failed') && (
        <div role="status" className="mb-4 flex items-start gap-2 rounded-md border border-border bg-muted/50 px-4 py-3 text-sm text-foreground">
          <Info size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
          {t(notice === 'magnet-created' ? 'magnetNoticeCreated'
            : notice === 'magnet-reused' ? 'magnetNoticeReused' : 'magnetNoticeJobFailed')}
        </div>
      )}

      {state.error && (
        <div className="mb-4 flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700 dark:border-red-800 dark:bg-red-950 dark:text-red-400">
          <AlertCircle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
          {state.error}
        </div>
      )}

      <div className="flex flex-col gap-4">
        <JobsToolbar
          query={query}
          facets={data?.facets ?? null}
          hasActiveProvider={state.hasActiveProvider}
          onChange={setQuery}
          onRefresh={() => void state.refresh()}
        />

        <div className="flex flex-col rounded-lg border border-border bg-card shadow-sm lg:flex-row">
          <div className="min-w-0 flex-1">
            {/* Dimmed only if the answer is slow, to avoid flicker. */}
            <div
              className={`overflow-x-auto transition-opacity ${data && !state.upToDate ? 'opacity-60 delay-300' : ''}`}
              aria-busy={!state.upToDate && !state.error}
            >
              <JobsTable
                items={data?.items ?? null}
                total={data?.total ?? 0}
                failed={state.error !== null}
                filtered={hasFilters(query)}
                hasActiveProvider={state.hasActiveProvider}
                selectedJobId={state.selectedJobId}
                sort={query.sort}
                order={query.order}
                onSort={(sort, order) => setQuery({ sort, order })}
                onSelect={select}
                onClearFilters={state.clearAllFilters}
              />
            </div>
            {data && data.total > 0 && (
              <JobsPagination
                data={data}
                onPage={(page) => setQuery({ page })}
                onPageSize={(perPage) => setQuery({ perPage })}
              />
            )}
          </div>

          {state.selectedJobId && (
            <div
              {...panel.props}
              tabIndex={-1}
              className="border-t border-border focus:outline-none lg:w-[clamp(480px,34vw,620px)] lg:shrink-0 lg:border-l lg:border-t-0"
            >
              {state.selectedJob ? (
                <JobDetailsSheet
                  key={state.selectedJob.id}
                  job={state.selectedJob}
                  actionPending={state.actionPending}
                  actionError={state.actionError}
                  onClose={state.clearSelection}
                  onAction={act}
                  onDeleteRequest={askDelete}
                  onDismissError={dismissError}
                />
              ) : (
                <JobDetailsPlaceholder error={state.detailError} onClose={state.clearSelection} />
              )}
            </div>
          )}
        </div>
      </div>

      {deletePendingJob && (
        <JobDeleteModal
          job={deletePendingJob}
          pending={state.actionPending === deletePendingJob.id}
          onConfirm={() => state.confirmDelete(deletePendingJob.id)}
          onClose={() => state.setDeletePendingId(null)}
        />
      )}
    </>
  )
}
