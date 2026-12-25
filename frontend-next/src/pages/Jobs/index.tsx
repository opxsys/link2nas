import { useState, useEffect } from 'react'
import { useLocation, useNavigate, Link } from 'react-router-dom'
import { AlertCircle, Info, PlusCircle } from 'lucide-react'
import { Button } from '@/components/ui/button'
import PageHeader from '@/components/layout/PageHeader'
import { useI18n } from '@/i18n'
import { useJobsState } from './useJobsState'
import { useMagnetSelection } from './useMagnetSelection'
import JobsToolbar from './JobsToolbar'
import JobsTable from './JobsTable'
import JobDeleteModal from './JobDeleteModal'
import JobPanel from './JobPanel'
import JobsPagination from './JobsPagination'
import { hasFilters } from './jobsQuery'
import { usePanelFocus } from './usePanelFocus'
import { useStableCallback } from '@/lib/useStableCallback'
import { useRoom } from '@/lib/useRoom'

/** From this width, the list and the detail stand side by side. */
const TWO_PANES = 890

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
  const [zone, room] = useRoom(TWO_PANES)
  // An empty account has its own button in the middle of the page: one is enough.
  const empty = data?.total === 0 && !hasFilters(query)

  return (
    <>
      <PageHeader
        title={t('navJobs')}
        actions={state.hasActiveProvider === true && !empty && (
          <Button asChild>
            <Link to="/jobs/new">
              <PlusCircle size={14} aria-hidden="true" />
              {t('navNewJob')}
            </Link>
          </Button>
        )}
      />

      {notice === 'no-active-provider' && (
        <div className="mb-4 flex items-start gap-2 rounded-md border border-warning/30 bg-warning-soft px-4 py-3 text-sm text-warning">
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
        <div className="mb-4 flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive-soft px-4 py-3 text-sm text-destructive">
          <AlertCircle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
          {state.error}
        </div>
      )}

      <div ref={zone} className="flex flex-col gap-3">
        <JobsToolbar
          query={query}
          facets={data?.facets ?? null}
          onChange={setQuery}
          onRefresh={() => void state.refresh()}
        />

        <div className="flex items-start gap-5">
          <div className="jobs-list min-w-0 flex-1 rounded-md border border-border bg-card">
            {/* Dimmed only if the answer is slow, to avoid flicker. */}
            <div
              className={`transition-opacity ${data && !state.upToDate ? 'opacity-60 delay-300' : ''}`}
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

          <JobPanel
            wide={room.wide}
            height={room.height}
            nothingListed={data?.total === 0}
            selectedJobId={state.selectedJobId}
            job={state.selectedJob}
            error={state.detailError}
            focus={panel.props}
            actionPending={state.actionPending}
            actionError={state.actionError}
            onClose={state.clearSelection}
            onAction={act}
            onDeleteRequest={askDelete}
            onDismissError={dismissError}
          />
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
