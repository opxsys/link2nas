import { CircleX } from 'lucide-react'
import { useI18n } from '@/i18n'
import { explainError } from '@/lib/jobErrors'
import type { JobCapabilities } from '../JobCapabilities'
import type { RealJob } from '@/api/jobs'

function Problem({ title, advice, raw }: { title: string; advice?: string; raw: string | null }) {
  const { t } = useI18n()
  return (
    <div className="rounded-md border border-destructive/30 bg-destructive-soft px-3 py-2 text-sm">
      <p className="flex items-center gap-2 font-semibold text-destructive">
        <CircleX size={15} aria-hidden="true" className="shrink-0" />{title}
      </p>
      {advice && <p className="mt-1 text-foreground">{advice}</p>}
      {raw && (
        <details className="text-muted-foreground">
          <summary className="cursor-pointer py-1.5 pointer-coarse:py-3">{t('techDetail')}</summary>
          <p className="pb-1 text-xs [overflow-wrap:anywhere]">{raw}</p>
        </details>
      )}
    </div>
  )
}

/** What went wrong and what to do about it; the raw message stays folded. */
export default function JobError({ job, cap }: { job: RealJob; cap: JobCapabilities }) {
  const { t } = useI18n()
  const failed = job.status === 'failed'
  const destinationFailed = job.destination_status === 'failed'
  const canRetry = cap.canRestart || cap.canStart
  const canResend = cap.canResend || cap.canSendDirect || cap.canSendOtherDest || cap.canChooseSendDest

  const cause = explainError(job.error_message)
  const destinationCause = explainError(job.destination_message)

  return (
    <>
      {(failed || job.error_message) && (
        <Problem
          title={t(cause?.title ?? (failed ? 'errProvider' : 'labelLastJobError'))}
          // A known cause says what to check; without one, only a restart can be proposed.
          advice={cause ? t(cause.advice) : failed && canRetry ? t('errProviderDo') : undefined}
          raw={job.error_message}
        />
      )}
      {destinationFailed && (
        <Problem
          title={t(destinationCause?.title ?? 'errDest')}
          advice={destinationCause ? t(destinationCause.advice) : canResend ? t('errDestDo') : undefined}
          raw={job.destination_message}
        />
      )}
    </>
  )
}
