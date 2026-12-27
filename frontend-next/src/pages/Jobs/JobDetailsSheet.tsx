import { memo, useId, useState } from 'react'
import { AlertCircle, X } from 'lucide-react'
import { cn } from '@/lib/utils'
import StatusBadge from '@/components/status/StatusBadge'
import { useI18n } from '@/i18n'
import JobFilesTable from './JobFilesTable'
import BreakableName from './BreakableName'
import JobActions from './detail/JobActions'
import JobError from './detail/JobError'
import JobRoute from './detail/JobRoute'
import SummaryTab from './detail/SummaryTab'
import DestinationTab from './detail/DestinationTab'
import LinksTab from './detail/LinksTab'
import TechnicalTab from './detail/TechnicalTab'
import { ICON_BUTTON } from './detail/CopyButton'
import { jobName } from './jobs.types'
import { getJobCapabilities } from './JobCapabilities'
import type { JobActionPayload } from './jobActions'
import type { RealJob } from '@/api/jobs'

type Tab = 'summary' | 'destination' | 'files' | 'links' | 'technical'

interface Props {
  job: RealJob
  actionPending: string | null
  actionError: string | null
  /** Absent in the full-screen window, which closes itself. */
  onClose?: () => void
  onAction: (action: string, jobId: string, payload?: JobActionPayload) => Promise<void>
  onDeleteRequest: (jobId: string) => void
  onDismissError?: () => void
}

/** The job's detail: name, status, itinerary, problem, actions, then the tabs. */
function JobDetailsSheet({ job, actionPending, actionError, onClose, onAction, onDeleteRequest, onDismissError }: Props) {
  const { t } = useI18n()
  const id = useId()
  const [tab, setTab] = useState<Tab>('summary')
  const cap = getJobCapabilities(job)
  const busy = actionPending === job.id

  const links: string[] = []
  if (job.download_url) links.push(job.download_url)
  else job.output_links.forEach((l) => { if (l.url) links.push(l.url) })

  const tabs: { id: Tab; label: string }[] = [
    { id: 'summary', label: t('tabSummary') },
    { id: 'destination', label: t('tabDestination') },
    { id: 'files', label: t('tabFiles') },
    { id: 'links', label: t('tabLinks') },
    { id: 'technical', label: t('tabTechnical') },
  ]
  // The window already has its own title above the name.
  const Name = onClose ? 'h2' : 'h3'

  return (
    <div className="flex flex-col gap-3 p-4">
      <div className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <Name className="font-semibold text-foreground [overflow-wrap:anywhere]"><BreakableName name={jobName(job)} /></Name>
          <div className="mt-1.5"><StatusBadge status={job.status} /></div>
        </div>
        {onClose && (
          <button type="button" onClick={onClose} className={ICON_BUTTON} aria-label={t('close')}>
            <X size={15} aria-hidden="true" />
          </button>
        )}
      </div>

      <JobRoute job={job} />
      <JobError job={job} cap={cap} />

      <JobActions job={job} cap={cap} links={links} busy={busy} onAction={onAction}
        onDeleteRequest={onDeleteRequest} onTransfer={() => setTab('destination')} />

      {actionError && (
        <div role="alert" className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive-soft px-3 py-2 text-sm text-destructive">
          <AlertCircle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
          <span className="min-w-0 flex-1 [overflow-wrap:anywhere]"><span className="font-semibold">{t('actionFailed')}</span> {actionError}</span>
          {onDismissError && (
            <button type="button" onClick={onDismissError} className={cn(ICON_BUTTON, '-my-1 text-destructive')} aria-label={t('ariaDismissError')}>
              <X size={14} aria-hidden="true" />
            </button>
          )}
        </div>
      )}

      <div role="tablist" aria-label={t('ariaJobSections')} className="flex flex-wrap border-b border-border">
        {tabs.map(({ id: key, label }) => (
          <button key={key} id={`${id}-${key}`} type="button" role="tab" onClick={() => setTab(key)}
            aria-selected={tab === key} aria-controls={`${id}-panel`}
            className={cn('min-h-9 border-b-2 px-2 text-sm pointer-coarse:min-h-11',
              tab === key ? 'border-primary font-semibold text-primary' : 'border-transparent text-muted-foreground hover:text-foreground')}>
            {label}
          </button>
        ))}
      </div>

      <div role="tabpanel" id={`${id}-panel`} aria-labelledby={`${id}-${tab}`} className="flex flex-col gap-2.5">
        {tab === 'summary' && <SummaryTab job={job} hasLinks={links.length > 0} onOpenLinks={() => setTab('links')} />}
        {tab === 'destination' && <DestinationTab job={job} hasDestination={cap.hasAnyDestination} />}
        {tab === 'files' && (
          <JobFilesTable
            files={job.files}
            fileBusy={busy}
            onUnrestrictFile={
              job.output_mode === 'per_file' && ['downloaded', 'ready', 'completed', 'partially_ready'].includes(job.status)
                ? (fid) => void onAction('unrestrict_file', job.id, { file_id: fid })
                : undefined
            }
          />
        )}
        {tab === 'links' && <LinksTab job={job} links={links} busy={busy} onAction={onAction} />}
        {tab === 'technical' && <TechnicalTab job={job} />}
      </div>
    </div>
  )
}

/** Unchanged details are not rendered again while the list is polled. */
export default memo(JobDetailsSheet)
