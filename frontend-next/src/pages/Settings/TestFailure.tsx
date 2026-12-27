import { explainError, type ErrorHelp } from '@/lib/jobErrors'
import { useErrorText } from '@/lib/serverMessages/useErrorText'
import { useI18n } from '@/i18n'

/** Why a connection test failed, in the interface's words when the cause is known. */
export default function TestFailure({ message, explain = explainError }: {
  message: string
  explain?: (raw: string) => Pick<ErrorHelp, 'title' | 'advice'> | null
}) {
  const { t } = useI18n()
  const errorText = useErrorText()
  const help = explain(message)
  // Not a known cause of a failed test: it may still be a known refusal.
  if (!help) return <span className="min-w-0 [overflow-wrap:anywhere]">{errorText(new Error(message), message)}</span>
  return (
    <div className="min-w-0">
      <p>{t(help.title)} {t(help.advice)}</p>
      <details>
        <summary className="cursor-pointer py-1 pointer-coarse:py-3.5">{t('techDetail')}</summary>
        <p className="[overflow-wrap:anywhere]">{message}</p>
      </details>
    </div>
  )
}
