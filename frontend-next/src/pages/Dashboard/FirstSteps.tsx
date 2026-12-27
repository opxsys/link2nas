// Shown while nothing can be sent yet: only the steps that are really left.
import { Link } from 'react-router-dom'
import { CircleCheck, CircleDashed } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useI18n, type TranslationKey } from '@/i18n'

interface Step {
  title: TranslationKey
  why?: TranslationKey
  done: boolean
  settings?: 'providers' | 'destinations'
}

export default function FirstSteps({ hasDestination }: { hasDestination: boolean }) {
  const { t } = useI18n()
  const steps: Step[] = [
    { title: 'stepAccount', done: true },
    { title: 'stepProvider', why: 'stepProviderWhy', done: false, settings: 'providers' },
    { title: 'stepDestination', why: 'stepDestinationWhy', done: hasDestination, settings: 'destinations' },
  ]
  const next = steps.find((step) => !step.done)

  return (
    <section aria-labelledby="first-steps">
      <h2 id="first-steps" className="mb-2 text-base font-semibold text-foreground">{t('stepsTitle')}</h2>
      <ol className="divide-y divide-border rounded-md border border-border bg-card">
        {steps.map((step) => (
          <li key={step.title} className="flex flex-wrap items-center gap-3 p-4">
            {step.done
              ? <CircleCheck size={20} aria-hidden="true" className="shrink-0 text-success" />
              : <CircleDashed size={20} aria-hidden="true" className="shrink-0 text-muted-foreground" />}
            <div className="min-w-[180px] flex-1">
              <p className="font-semibold text-foreground">
                {t(step.title)}
                {step.done && <span className="sr-only"> — {t('stepDone')}</span>}
              </p>
              {step.why && !step.done && <p className="text-sm text-muted-foreground">{t(step.why)}</p>}
            </div>
            {!step.done && step.settings && (
              <Button asChild variant={step === next ? 'default' : 'outline'}>
                <Link to={`/settings?section=${step.settings}`} aria-label={`${t('configure')} : ${t(step.title)}`}>
                  {t('configure')}
                </Link>
              </Button>
            )}
          </li>
        ))}
      </ol>
    </section>
  )
}
