import { cn } from '@/lib/utils'
import { useI18n } from '@/i18n'
import SortHeader from './SortHeader'
import JobRow from './JobRow'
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
          <JobRow key={job.id} job={job} selected={selectedJobId === job.id} onSelect={onSelect} t={t} />
        ))}
      </tbody>
    </table>
  )
}
