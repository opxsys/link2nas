import { CircleCheck, CircleDashed, CircleMinus, CircleX, LoaderCircle, type LucideIcon } from 'lucide-react'
import { useI18n, type TranslationKey } from '@/i18n'
import { cn } from '@/lib/utils'
import { jobCycle, type StepState } from '../jobCycle'
import { jobDestination, jobProvider } from '../jobs.types'
import { sourceLabel } from './labels'
import ProgressBar from './ProgressBar'
import type { RealJob } from '@/api/jobs'

const LOOK: Record<StepState, { icon: LucideIcon; tone: string; word: TranslationKey }> = {
  done: { icon: CircleCheck, tone: 'text-success', word: 'stepDone' },
  now: { icon: LoaderCircle, tone: 'text-progress', word: 'stepNow' },
  wait: { icon: CircleDashed, tone: 'text-muted-foreground', word: 'stepWait' },
  fail: { icon: CircleX, tone: 'text-destructive', word: 'stepFail' },
  stop: { icon: CircleMinus, tone: 'text-muted-foreground', word: 'stepStop' },
}

/** The job's itinerary: source, debrid, destination. Each step is an icon, a word and a colour. */
export default function JobRoute({ job }: { job: RealJob }) {
  const { t } = useI18n()
  const cycle = jobCycle(job)
  const stations: { title: string; name: string; state: StepState }[] = [
    { title: t('routeSource'), name: sourceLabel(job.source_type, t), state: 'done' },
    { title: t('routeDebrid'), name: jobProvider(job), state: cycle.debrid },
    { title: t('routeDestination'), name: jobDestination(job) ?? t('linksOnly'), state: cycle.end },
  ]

  return (
    <div className="flex flex-col gap-2">
      <ol aria-label={t('jobRoute')} className="grid grid-cols-3">
        {stations.map(({ title, name, state }, index) => {
          const { icon: Icon, tone, word } = LOOK[state]
          return (
            <li key={title} className="flex min-w-0 flex-col items-center gap-0.5 px-1 text-center">
              <span className="flex w-full items-center gap-1" aria-hidden="true">
                <span className={cn('h-0.5 flex-1', index && (state === 'wait' || state === 'stop' ? 'border-t-2 border-dashed border-border' : 'bg-border'))} />
                <Icon size={18} className={cn('shrink-0', tone)} />
                <span className={cn('h-0.5 flex-1', index < 2 && 'bg-border')} />
              </span>
              <span className="text-xs font-semibold text-foreground">{title}</span>
              <span className="max-w-full text-xs text-muted-foreground [overflow-wrap:anywhere]">{name}</span>
              <span className={cn('text-xs', tone)}>{t(word)}</span>
            </li>
          )
        })}
      </ol>
      {cycle.percent !== null && (
        <ProgressBar percent={cycle.percent} label={t(cycle.end === 'now' ? 'labelDestProgress' : 'labelDownloadProgress')} />
      )}
    </div>
  )
}
