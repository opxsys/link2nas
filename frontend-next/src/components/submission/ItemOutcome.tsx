// What became of one link, file or search result, said the same way everywhere.
import { Link } from 'react-router-dom'
import { CircleCheck, CircleX, Info, TriangleAlert } from 'lucide-react'
import { cn } from '@/lib/utils'
import { explainError, type ErrorHelp } from '@/lib/jobErrors'
import type { ItemState, SubmissionItem } from '@/lib/submission'
import { useI18n, type TranslationKey } from '@/i18n'

const STATES: Record<ItemState, { label: TranslationKey; icon: typeof Info; tone: string }> = {
  created: { label: 'itemCreated', icon: CircleCheck, tone: 'text-success' },
  reused: { label: 'itemReused', icon: Info, tone: 'text-primary' },
  reusedInactive: { label: 'itemReusedInactive', icon: TriangleAlert, tone: 'text-warning' },
  notStarted: { label: 'itemNotStarted', icon: TriangleAlert, tone: 'text-warning' },
  notSent: { label: 'itemNotSent', icon: TriangleAlert, tone: 'text-warning' },
  failed: { label: 'itemFailed', icon: CircleX, tone: 'text-destructive' },
  refused: { label: 'itemRefused', icon: CircleX, tone: 'text-destructive' },
  unknown: { label: 'itemUnknown', icon: TriangleAlert, tone: 'text-warning' },
}

const LINK = 'inline-flex min-h-8 items-center text-sm font-medium text-primary underline underline-offset-4 hover:no-underline pointer-coarse:min-h-11'

/** The cause and the action for one item, when something went wrong. */
function help(item: Omit<SubmissionItem, 'key' | 'name'>): ErrorHelp | null {
  if (item.state === 'created' || item.state === 'reused') return null
  if (item.state === 'unknown') return { title: 'unknownTitle', advice: 'unknownDo' }
  const known = explainError(item.error)
  // The job started: what went wrong after that is the transfer, whatever it says.
  if (item.state === 'notSent' && (!known || known.settings === 'providers')) {
    return { title: 'errDest', advice: 'errDestDoSettings', settings: 'destinations' }
  }
  if (known) return known
  return item.error ? { title: 'errRefused', advice: 'errRefusedDo' } : null
}

/** The state of one item, in an icon and words. */
export function OutcomeStatus({ state }: { state: ItemState }) {
  const { t } = useI18n()
  const { label, icon: Icon, tone } = STATES[state]
  return (
    <p className={cn('flex items-center gap-1.5 text-sm font-medium', tone)}>
      <Icon size={15} aria-hidden="true" className="shrink-0" />{t(label)}
    </p>
  )
}

/** The cause, the action, the way to the job and the server's own words. */
export function OutcomeDetail({ item }: { item: Omit<SubmissionItem, 'key' | 'name'> }) {
  const { t } = useI18n()
  const problem = help(item)
  return (
    <>
      {problem && (
        <div className="mt-1 text-sm">
          <p className="text-foreground">{t(problem.title)}</p>
          <p className="text-muted-foreground">{t(problem.advice)}</p>
        </div>
      )}
      <div className="flex flex-wrap items-center gap-x-4">
        {item.jobId && <Link to="/jobs" state={{ selectedJobId: item.jobId }} className={LINK}>{t('viewJob')}</Link>}
        {item.state === 'unknown' && <Link to="/jobs" className={LINK}>{t('allJobs')}</Link>}
        {problem?.settings && (
          <Link to={`/settings?section=${problem.settings}`} className={LINK}>{t('openSettings')}</Link>
        )}
      </div>
      {problem && item.error && (
        <details className="text-muted-foreground">
          <summary className="cursor-pointer py-1.5 text-sm pointer-coarse:py-3">{t('techDetail')}</summary>
          <p className="pb-1 text-xs [overflow-wrap:anywhere]">{item.error}</p>
        </details>
      )}
    </>
  )
}
