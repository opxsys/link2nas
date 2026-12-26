// What became of each link or file that was sent: created, started, or why not.
import { Link } from 'react-router-dom'
import { CircleCheck, CircleX, Info, TriangleAlert } from 'lucide-react'
import { Button } from '@/components/ui/button'
import BreakableName from '@/pages/Jobs/BreakableName'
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

const TOTALS: [TranslationKey, ItemState[]][] = [
  ['sumCreated', ['created', 'notStarted', 'notSent', 'failed']],
  ['sumNotStarted', ['notStarted']],
  ['sumReused', ['reused', 'reusedInactive']],
  ['sumRefused', ['refused']],
  ['sumUnknown', ['unknown']],
]

const LINK = 'inline-flex min-h-8 items-center text-sm font-medium text-primary underline underline-offset-4 hover:no-underline pointer-coarse:min-h-11'

/** The cause and the action for one item, when something went wrong. */
function help(item: SubmissionItem): ErrorHelp | null {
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

function Item({ item }: { item: SubmissionItem }) {
  const { t } = useI18n()
  const { label, icon: Icon, tone } = STATES[item.state]
  const problem = help(item)
  return (
    <li className="px-4 py-3">
      {item.name && (
        <p className="font-semibold text-foreground [overflow-wrap:anywhere]"><BreakableName name={item.name} /></p>
      )}
      <p className={cn('flex items-center gap-1.5 text-sm font-medium', tone)}>
        <Icon size={15} aria-hidden="true" className="shrink-0" />{t(label)}
      </p>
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
    </li>
  )
}

export default function SubmissionOutcome({ items, onDismiss }: { items: SubmissionItem[]; onDismiss: () => void }) {
  const { t } = useI18n()
  const totals = TOTALS
    .map(([label, states]) => ({ label, count: items.filter((item) => states.includes(item.state)).length }))
    .filter((total) => total.count > 0)

  return (
    <section aria-label={t('submissionResult')} className="rounded-md border border-border bg-card">
      <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-2">
        <p className="text-sm font-semibold text-foreground">
          {totals.map(({ label, count }) => `${count} ${t(label)}`).join(', ')}
        </p>
        <Button variant="ghost" size="sm" onClick={onDismiss}>{t('dismiss')}</Button>
      </div>
      <ul className="divide-y divide-border">
        {items.map((item) => <Item key={item.key} item={item} />)}
      </ul>
    </section>
  )
}
