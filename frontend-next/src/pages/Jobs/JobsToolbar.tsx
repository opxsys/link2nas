import { useState } from 'react'
import { RefreshCw, SlidersHorizontal } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { FIELD } from '@/components/ui/field'
import { cn } from '@/lib/utils'
import { useI18n } from '@/i18n'
import { JOB_STATUS_OPTIONS } from './jobs.utils'
import SearchInput from './SearchInput'
import FacetSelect from './FacetSelect'
import type { JobPage } from '@/api/jobs'
import type { JobSort, JobsQuery, SortOrder } from './jobsQuery'

interface JobsToolbarProps {
  query: JobsQuery
  facets: JobPage['facets'] | null
  onChange: (patch: Partial<JobsQuery>, options?: { replace?: boolean }) => void
  onRefresh: () => void
}

/** Sorts offered in the list, including by the columns a narrow one hides. */
const SORTABLE = [
  ['created_at', 'colCreated'], ['updated_at', 'labelUpdated'], ['name', 'colName'],
  ['size', 'colSize'], ['status', 'colStatus'],
] as const

export default function JobsToolbar({ query, facets, onChange, onRefresh }: JobsToolbarProps) {
  const { t } = useI18n()
  const [open, setOpen] = useState(false)

  const known = JOB_STATUS_OPTIONS.map(({ value, labelKey }) => ({ value: value as string, label: t(labelKey) }))
  const statuses = [...known, ...(facets?.statuses ?? [])
    .filter((facet) => !known.some((o) => o.value === facet.value))
    .map(({ value }) => ({ value, label: value }))]
  const providers = (facets?.providers ?? []).map(({ value }) => ({ value, label: value }))
  const destinations = (facets?.destinations ?? []).map(({ value }) => ({
    value, label: value === 'links-only' ? t('linksOnly') : value,
  }))
  const active = [query.status, query.provider, query.destination].filter(Boolean).length

  return (
    <div className="flex flex-wrap items-center gap-2">
      <SearchInput value={query.q} onSearch={(q) => onChange({ q }, { replace: true })} />

      {/* On a phone the choices fold away behind one button. */}
      <Button type="button" variant="outline" className="md:hidden" aria-expanded={open} onClick={() => setOpen(!open)}>
        <SlidersHorizontal size={14} aria-hidden="true" />
        {t('filters')}{active > 0 && ` (${active})`}
      </Button>
      <Button type="button" variant="outline" size="icon" onClick={onRefresh} aria-label={t('ariaRefreshJobs')}>
        <RefreshCw size={14} aria-hidden="true" />
      </Button>

      <div className={cn('w-full grid-cols-2 gap-2 md:grid md:grid-cols-4', open ? 'grid' : 'hidden')}>
        <FacetSelect value={query.status} label={t('ariaFilterStatus')} all={t('allStatuses')}
          options={statuses} counts={facets?.statuses ?? null} onChange={(status) => onChange({ status })} />
        <FacetSelect value={query.provider} label={t('ariaFilterProvider')} all={t('allProviders')}
          options={providers} counts={facets?.providers ?? null} onChange={(provider) => onChange({ provider })} />
        <FacetSelect value={query.destination} label={t('ariaFilterDestination')} all={t('allDestinations')}
          options={destinations} counts={facets?.destinations ?? null} onChange={(destination) => onChange({ destination })} />
        <select
          aria-label={t('sortBy')}
          value={`${query.sort}:${query.order}`}
          onChange={(e) => {
            const [sort, order] = e.target.value.split(':') as [JobSort, SortOrder]
            onChange({ sort, order })
          }}
          className={FIELD}
        >
          {SORTABLE.flatMap(([sort, label]) => (['desc', 'asc'] as const).map((order) => (
            <option key={`${sort}:${order}`} value={`${sort}:${order}`}>
              {t(label)} ({t(order === 'asc' ? 'sortAsc' : 'sortDesc')})
            </option>
          )))}
        </select>
      </div>
    </div>
  )
}
