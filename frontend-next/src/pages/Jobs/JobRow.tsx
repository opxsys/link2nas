import { memo } from 'react'
import { CircleX } from 'lucide-react'
import { cn } from '@/lib/utils'
import { formatDateTime } from '@/lib/formatDate'
import StatusBadge from '@/components/status/StatusBadge'
import { jobCycle } from './jobCycle'
import BreakableName from './BreakableName'
import { displayValue } from './jobs.utils'
import { formatBytes } from './jobs.types'
import type { JobListItem } from '@/api/jobs'
import type { TranslationKey } from '@/i18n'

interface JobRowProps {
  job: JobListItem
  /** Absent: the row leads elsewhere instead of opening a panel. */
  selected?: boolean
  onSelect: (id: string, fromKeyboard: boolean) => void
  t: (key: TranslationKey) => string
  lang: string
}

const TD = 'px-3 py-1 align-middle'

/** Rendered again only when its job, its selection or the language changes. */
function JobRow({ job, selected, onSelect, t, lang }: JobRowProps) {
  const cycle = jobCycle(job)
  const destination = job.destination_profile_name || job.destination_name || t('linksOnly')
  return (
    <tr
      role="row"
      // detail is 0 for a click made with Enter or Space.
      onClick={(event) => onSelect(job.id, event.detail === 0)}
      className={cn('cursor-pointer border-t border-border', selected ? 'bg-primary-soft' : 'hover:bg-muted')}
      aria-selected={selected}
    >
      <td role="cell" className={cn(TD, 'col-name')}>
        {/* Its click reaches the row: the keyboard opens the detail like the mouse. */}
        <button
          type="button"
          className="flex min-h-7 w-full items-center rounded-sm text-left font-semibold text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring pointer-coarse:min-h-11"
          title={job.name}
          aria-expanded={selected}
        >
          <span className="line-clamp-2 min-w-0 [overflow-wrap:anywhere]"><BreakableName name={job.name} /></span>
        </button>
      </td>
      <td role="cell" className={cn(TD, 'col-destination truncate text-muted-foreground')} title={destination}>{destination}</td>
      <td role="cell" className={cn(TD, 'col-status')}>
        <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
          {/* A selected row has the soft blue the "links" badge also uses. */}
          <StatusBadge status={job.status} className={selected ? 'ring-1 ring-border' : undefined} />
          {cycle.percent !== null && (
            <span className="text-xs text-muted-foreground">
              {cycle.end === 'now' && `${t('sendingShort')} `}{cycle.percent}%
            </span>
          )}
          {cycle.end === 'fail' && (
            <span className="inline-flex items-center gap-1 text-xs text-destructive">
              <CircleX size={12} aria-hidden="true" />{t('sendFailedShort')}
            </span>
          )}
        </span>
      </td>
      <td role="cell" className={cn(TD, 'col-size text-muted-foreground')}>{formatBytes(job.filesize, lang)}</td>
      <td role="cell" className={cn(TD, 'col-date text-muted-foreground')}>{displayValue(formatDateTime(job.created_at, lang))}</td>
    </tr>
  )
}

export default memo(JobRow)
