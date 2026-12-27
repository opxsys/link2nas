// The last changed jobs, written like the Jobs list; choosing one opens it there.
import { memo, useCallback } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import JobRow from '@/pages/Jobs/JobRow'
import { useI18n } from '@/i18n'
import type { JobListItem } from '@/api/jobs'
import '@/pages/Jobs/jobs.css'
import './recentJobs.css'

interface Props {
  /** Already sorted by last update and limited. */
  jobs: JobListItem[] | null
  loading: boolean
}

const TH = 'bg-muted px-3 py-1.5 text-left text-xs font-semibold text-muted-foreground'

function DashboardRecentJobs({ jobs, loading }: Props) {
  const { t, lang } = useI18n()
  const navigate = useNavigate()
  const open = useCallback((id: string) => navigate('/jobs', { state: { selectedJobId: id } }), [navigate])

  return (
    <section aria-labelledby="recent-jobs">
      <div className="mb-1 flex items-center justify-between gap-3">
        <h2 id="recent-jobs" className="text-base font-semibold text-foreground">{t('dashRecentJobs')}</h2>
        <Link to="/jobs" className="inline-flex min-h-8 items-center text-sm font-medium text-primary underline underline-offset-4 hover:no-underline pointer-coarse:min-h-11">
          {t('allJobs')}
        </Link>
      </div>
      <div className="jobs-list recent-jobs overflow-hidden rounded-md border border-border bg-card">
        {loading ? (
          <p className="px-4 py-6 text-center text-sm text-muted-foreground">{t('loading')}</p>
        ) : !jobs || jobs.length === 0 ? (
          <p className="px-4 py-6 text-center text-sm text-muted-foreground">{t('dashNoJobsYet')}</p>
        ) : (
          <table role="table" className="jobs-table text-sm">
            <thead role="rowgroup">
              <tr role="row">
                <th role="columnheader" className={`${TH} col-name`}>{t('colName')}</th>
                <th role="columnheader" className={`${TH} col-destination`}>{t('colDestination')}</th>
                <th role="columnheader" className={`${TH} col-status`}>{t('colStatus')}</th>
                <th role="columnheader" className={`${TH} col-size`}>{t('colSize')}</th>
                <th role="columnheader" className={`${TH} col-date`}>{t('colCreated')}</th>
              </tr>
            </thead>
            <tbody role="rowgroup">
              {jobs.map((job) => <JobRow key={job.id} job={job} onSelect={open} t={t} lang={lang} />)}
            </tbody>
          </table>
        )}
      </div>
    </section>
  )
}

export default memo(DashboardRecentJobs)
