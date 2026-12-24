import { RefreshCw, PlusCircle } from 'lucide-react'
import { Link } from 'react-router-dom'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'
import { JOB_STATUS_OPTIONS } from './jobs.utils'
import SearchInput from './SearchInput'
import FacetSelect from './FacetSelect'
import type { JobPage } from '@/api/jobs'
import type { JobsQuery } from './jobsQuery'

interface JobsToolbarProps {
  query: JobsQuery
  facets: JobPage['facets'] | null
  hasActiveProvider: boolean | null
  onChange: (patch: Partial<JobsQuery>, options?: { replace?: boolean }) => void
  onRefresh: () => void
}

export default function JobsToolbar({ query, facets, hasActiveProvider, onChange, onRefresh }: JobsToolbarProps) {
  const { t } = useI18n()

  const known = JOB_STATUS_OPTIONS.map(({ value, labelKey }) => ({ value: value as string, label: t(labelKey) }))
  const statuses = [...known, ...(facets?.statuses ?? [])
    .filter((facet) => !known.some((o) => o.value === facet.value))
    .map(({ value }) => ({ value, label: value }))]
  const providers = (facets?.providers ?? []).map(({ value }) => ({ value, label: value }))
  const destinations = (facets?.destinations ?? []).map(({ value }) => ({
    value, label: value === 'links-only' ? t('linksOnly') : value,
  }))

  return (
    <div className="flex flex-wrap items-center gap-2">
      <SearchInput value={query.q} onSearch={(q) => onChange({ q }, { replace: true })} />

      <FacetSelect value={query.status} label={t('ariaFilterStatus')} all={t('allStatuses')}
        options={statuses} counts={facets?.statuses ?? null} onChange={(status) => onChange({ status })} />
      <FacetSelect value={query.provider} label={t('ariaFilterProvider')} all={t('allProviders')}
        options={providers} counts={facets?.providers ?? null} onChange={(provider) => onChange({ provider })} />
      <FacetSelect value={query.destination} label={t('ariaFilterDestination')} all={t('allDestinations')}
        options={destinations} counts={facets?.destinations ?? null} onChange={(destination) => onChange({ destination })} />

      <Button variant="outline" size="icon" onClick={onRefresh} aria-label={t('ariaRefreshJobs')}>
        <RefreshCw size={14} aria-hidden="true" />
      </Button>

      {hasActiveProvider === true && (
        <Button asChild size="sm">
          <Link to="/jobs/new">
            <PlusCircle size={14} aria-hidden="true" />
            {t('navNewJob')}
          </Link>
        </Button>
      )}
    </div>
  )
}
