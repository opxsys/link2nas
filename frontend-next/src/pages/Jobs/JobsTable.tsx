import { useI18n } from '@/i18n'
import SortHeader from './SortHeader'
import { TH } from './tableStyles'
import JobRow from './JobRow'
import { EmptyNoProvider, EmptyNoJobs, EmptyFiltered } from './JobsEmptyState'
import type { JobListItem } from '@/api/jobs'
import type { JobSort, SortOrder } from './jobsQuery'
import './jobs.css'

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

export default function JobsTable({
  items, total, failed, filtered, hasActiveProvider,
  selectedJobId, sort, order, onSort, onSelect, onClearFilters,
}: JobsTableProps) {
  const { t, lang } = useI18n()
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
    <table role="table" className="jobs-table text-sm">
      <thead role="rowgroup">
        <tr role="row">
          <SortHeader {...sorting} column="name" initial="asc" label={t('colName')} className="col-name" />
          <th role="columnheader" className={`${TH} col-destination`}>{t('colDestination')}</th>
          <SortHeader {...sorting} column="status" initial="asc" label={t('colStatus')} className="col-status" />
          <SortHeader {...sorting} column="size" initial="desc" label={t('colSize')} className="col-size" />
          <SortHeader {...sorting} column="created_at" initial="desc" label={t('colCreated')} className="col-date" />
        </tr>
      </thead>
      <tbody role="rowgroup">
        {items.map((job) => (
          <JobRow key={job.id} job={job} selected={selectedJobId === job.id} onSelect={onSelect} t={t} lang={lang} />
        ))}
      </tbody>
    </table>
  )
}
