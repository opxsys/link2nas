import { memo } from 'react'
import { Link } from 'react-router-dom'
import SectionCard from '@/components/common/SectionCard'
import StatusBadge from '@/components/status/StatusBadge'
import UnavailableState from '@/components/common/UnavailableState'
import { useI18n } from '@/i18n'
import type { JobListItem } from '@/api/jobs'

interface Props {
  /** Already sorted by last update and limited. */
  jobs: JobListItem[] | null
  loading: boolean
}

function formatDate(iso: string): string {
  return new Date(iso).toLocaleString(undefined, {
    day: '2-digit', month: '2-digit', year: 'numeric',
    hour: '2-digit', minute: '2-digit',
  })
}

function DashboardRecentJobs({ jobs, loading }: Props) {
  const { t } = useI18n()

  return (
    <SectionCard
      title={t('dashRecentJobs')}
      actions={
        <Link to="/jobs" className="text-xs text-primary hover:underline">
          {t('viewAll')}
        </Link>
      }
      bodyClassName="p-0"
    >
      {loading ? (
        <p className="px-4 py-6 text-sm italic text-muted-foreground">{t('loading')}</p>
      ) : !jobs || jobs.length === 0 ? (
        <UnavailableState message={t('dashNoJobsYet')} className="py-6" />
      ) : (
        <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={t('dashRecentJobs')}>
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border">
                <th className="px-4 pb-2.5 pt-3 text-left text-xs font-medium text-muted-foreground">{t('colName')}</th>
                <th className="px-4 pb-2.5 pt-3 text-left text-xs font-medium text-muted-foreground">{t('colStatus')}</th>
                <th className="hidden px-4 pb-2.5 pt-3 text-left text-xs font-medium text-muted-foreground sm:table-cell">{t('colProvider')}</th>
                <th className="hidden px-4 pb-2.5 pt-3 text-left text-xs font-medium text-muted-foreground md:table-cell">{t('colDestination')}</th>
                <th className="hidden px-4 pb-2.5 pt-3 text-left text-xs font-medium text-muted-foreground lg:table-cell">{t('colCreated')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {jobs.map(job => {
                return (
                  <tr key={job.id} className="hover:bg-muted/40">
                    <td className="px-4 py-3">
                      <span className="block max-w-[200px] truncate font-medium text-foreground" title={job.name}>
                        {job.name}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={job.status} />
                    </td>
                    <td className="hidden px-4 py-3 text-muted-foreground sm:table-cell">
                      {job.provider_name || '—'}
                    </td>
                    <td className="hidden px-4 py-3 text-muted-foreground md:table-cell">
                      {job.destination_name || '—'}
                    </td>
                    <td className="hidden px-4 py-3 text-muted-foreground lg:table-cell">
                      {formatDate(job.created_at)}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </SectionCard>
  )
}

export default memo(DashboardRecentJobs)
