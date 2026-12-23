import { cn } from '@/lib/utils'
import StatusBadge from '@/components/status/StatusBadge'
import { useI18n } from '@/i18n'
import { displayValue } from './jobs.utils'
import { formatBytes } from './jobs.types'
import SortHeader from './SortHeader'
import { EmptyNoProvider, EmptyNoJobs, EmptyFiltered } from './JobsEmptyState'
import type { JobListItem } from '@/api/jobs'
import type { JobSort, SortOrder } from './jobsQuery'

interface JobsTableProps {
  /** null until the first answer. */
  items: JobListItem[] | null
  total: number
  failed: boolean
  filtered: boolean
  hasActiveProvider: boolean | null
  selectedJobId: string | null
  sort: JobSort
  order: SortOrder
  onSort: (sort: JobSort, order: SortOrder) => void
  onSelect: (id: string, fromKeyboard: boolean) => void
  onClearFilters: () => void
}

const TH = 'px-4 py-2.5 text-left text-xs font-medium text-muted-foreground'
const TD = 'px-4 py-3'

export default function JobsTable({
  items, total, failed, filtered, hasActiveProvider,
  selectedJobId, sort, order, onSort, onSelect, onClearFilters,
}: JobsTableProps) {
  const { t } = useI18n()
  const sorting = { sort, order, onSort }

  if (items === null) {
    if (failed) return null // the error is shown above the table
    return <div className="px-4 py-10 text-center text-sm text-muted-foreground">{t('loadingJobs')}</div>
  }

  if (total === 0) {
    if (hasActiveProvider === false) return <EmptyNoProvider />
    if (!filtered) return <EmptyNoJobs />
    return <EmptyFiltered onClearFilters={onClearFilters} />
  }

  return (
    <table className="w-full text-sm">
      <thead>
        <tr className="border-b border-border bg-muted/30">
          <SortHeader {...sorting} column="name" initial="asc" label={t('colName')} />
          <SortHeader {...sorting} column="status" initial="asc" label={t('colStatus')} />
          <th className={cn(TH, 'hidden sm:table-cell')}>{t('colProvider')}</th>
          <th className={cn(TH, 'hidden md:table-cell')}>{t('colDestination')}</th>
          <th className={cn(TH, 'hidden lg:table-cell')}>{t('colFiles')}</th>
          <SortHeader {...sorting} column="size" initial="desc" label={t('colSize')} className="hidden lg:table-cell" />
          <SortHeader {...sorting} column="created_at" initial="desc" label={t('colCreated')} className="hidden xl:table-cell" />
        </tr>
      </thead>
      <tbody className="divide-y divide-border">
        {items.map((job) => (
          <tr
            key={job.id}
            // detail is 0 for a click made with Enter or Space.
            onClick={(event) => onSelect(job.id, event.detail === 0)}
            className={cn(
              'cursor-pointer transition-colors hover:bg-muted/40',
              selectedJobId === job.id && 'bg-primary/5 hover:bg-primary/10',
            )}
            aria-selected={selectedJobId === job.id}
          >
            <td className={TD}>
              {/* Its click reaches the row: the keyboard opens the panel like the mouse. */}
              <button
                type="button"
                className="block max-w-[220px] truncate rounded-sm text-left font-medium text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                title={job.name}
                aria-expanded={selectedJobId === job.id}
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
        ))}
      </tbody>
    </table>
  )
}
