// Why the indexer could not answer, in the interface's words; its own words folded.
import { Link } from 'react-router-dom'
import { AlertCircle } from 'lucide-react'
import { useI18n } from '@/i18n'
import { indexerCause } from './indexerCause'

export default function SearchFailure({ message }: { message: string }) {
  const { t } = useI18n()
  const cause = indexerCause(message)
    ?? { title: 'prowlarrSearchFailedTitle' as const, advice: 'errRefusedDo' as const, settings: false }
  return (
    <div role="alert" className="flex items-start gap-3 rounded-md border border-destructive/30 bg-destructive-soft px-4 py-3 text-sm">
      <AlertCircle size={16} className="mt-0.5 shrink-0 text-destructive" aria-hidden="true" />
      <div className="min-w-0">
        <p className="font-semibold text-destructive">{t(cause.title)}</p>
        <p className="text-foreground">{t(cause.advice)}</p>
        {cause.settings && (
          <Link to="/settings?section=prowlarr" className="inline-flex min-h-8 items-center font-medium text-primary underline underline-offset-4 hover:no-underline pointer-coarse:min-h-11">
            {t('openSettings')}
          </Link>
        )}
        <details className="text-muted-foreground">
          <summary className="cursor-pointer py-1.5 pointer-coarse:py-3">{t('techDetail')}</summary>
          <p className="text-xs [overflow-wrap:anywhere]">{message}</p>
        </details>
      </div>
    </div>
  )
}
