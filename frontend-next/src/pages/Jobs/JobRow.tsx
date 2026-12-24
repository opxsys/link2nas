import { memo } from 'react'
import { cn } from '@/lib/utils'
import StatusBadge from '@/components/status/StatusBadge'
import { displayValue } from './jobs.utils'
import { formatBytes } from './jobs.types'
import type { JobListItem } from '@/api/jobs'
import type { TranslationKey } from '@/i18n'

interface JobRowProps {
  job: JobListItem
  selected: boolean
  onSelect: (id: string, fromKeyboard: boolean) => void
  t: (key: TranslationKey) => string
}

const TD = 'px-4 py-3'

/** Rendered again only when its job, its selection or the language changes. */
function JobRow({ job, selected, onSelect, t }: JobRowProps) {
  return (
    <tr
      // detail is 0 for a click made with Enter or Space.
      onClick={(event) => onSelect(job.id, event.detail === 0)}
      className={cn(
        'cursor-pointer transition-colors hover:bg-muted/40',
        selected && 'bg-primary/5 hover:bg-primary/10',
      )}
      aria-selected={selected}
    >
      <td className={TD}>
        {/* Its click reaches the row: the keyboard opens the panel like the mouse. */}
        <button
          type="button"
          className="block max-w-[220px] truncate rounded-sm text-left font-medium text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          title={job.name}
          aria-expanded={selected}
        >
          {job.name}
        </button>
      </td>
      <td className={TD}><StatusBadge status={job.status} /></td>
      <td className={cn(TD, 'hidden text-muted-foreground sm:table-cell')}>
        {displayValue(job.provider_profile_name || job.provider_name)}
      </td>
      <td className={cn(TD, 'hidden text-muted-foreground md:table-cell')}>
        {displayValue(job.destination_profile_name || job.destination_name, t('linksOnly'))}
      </td>
      <td className={cn(TD, 'hidden text-right text-muted-foreground lg:table-cell')}>
        {displayValue(job.files_count || null)}
      </td>
      <td className={cn(TD, 'hidden text-muted-foreground lg:table-cell')}>{formatBytes(job.filesize)}</td>
      <td className={cn(TD, 'hidden text-muted-foreground xl:table-cell')}>
        {job.created_at ? new Date(job.created_at).toLocaleDateString() : '—'}
      </td>
    </tr>
  )
}

export default memo(JobRow)
