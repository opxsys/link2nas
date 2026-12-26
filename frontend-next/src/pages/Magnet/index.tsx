import { Link } from 'react-router-dom'
import { Loader2 } from 'lucide-react'
import PageHeader from '@/components/layout/PageHeader'
import { Button } from '@/components/ui/button'
import { explainError } from '@/lib/jobErrors'
import { useI18n, type TranslationKey } from '@/i18n'
import { useMagnetSubmit } from './useMagnetSubmit'

// Server messages of the bulk endpoint that deserve a translated explanation.
const REJECTIONS: Array<[RegExp, TranslationKey]> = [
  [/provider config/i, 'magnetNoProvider'],
  [/destination config/i, 'magnetNoDestination'],
  [/local space/i, 'magnetNoLocalSpace'],
]

const LINK = 'text-sm font-medium text-primary underline underline-offset-4 hover:no-underline inline-block pointer-coarse:py-3'

export default function Magnet() {
  const { t } = useI18n()
  const { view, confirm, ignore } = useMagnetSubmit()

  function errorText(): string {
    if (view.kind === 'rejected') {
      const known = REJECTIONS.find(([pattern]) => pattern.test(view.message))
      if (known) return t(known[1])
      const help = explainError(view.message)
      return help ? `${t(help.title)} ${t(help.advice)}` : t('errRefused')
    }
    if (view.kind === 'invalid') return t('magnetInvalid')
    if (view.kind === 'unknown') return t('magnetUnknown')
    if (view.kind === 'auth') return t('magnetSessionExpired')
    return t('magnetEmpty')
  }

  return (
    <>
      <PageHeader title={t('magnetPageTitle')} />
      <div className="max-w-xl rounded-lg border border-border bg-card p-6 shadow-sm">
        {view.kind === 'sending' ? (
          <div role="status" className="flex items-center gap-3 text-sm text-muted-foreground">
            <Loader2 size={18} className="animate-spin" aria-hidden="true" />
            {t('magnetSending')}
          </div>
        ) : view.kind === 'returning' ? (
          <>
            <p role="status" className="mb-4 text-sm text-foreground">{t('magnetReturning')}</p>
            <Link to="/jobs" className={LINK}>{t('magnetOpenJobs')}</Link>
          </>
        ) : view.kind === 'confirm' ? (
          <>
            <p className="mb-3 text-sm text-foreground">{t('magnetConfirmText')}</p>
            <p className="break-words text-sm font-medium text-foreground">{view.name ?? t('magnetUnnamed')}</p>
            <p className="mb-4 text-xs text-muted-foreground">{t('magnetAccount')} : {view.account}</p>
            <div className="flex gap-2">
              <Button onClick={confirm}>{t('magnetAdd')}</Button>
              <Button variant="outline" onClick={ignore}>{t('magnetIgnore')}</Button>
            </div>
          </>
        ) : (
          <>
            <p role="alert" className="mb-4 text-sm text-foreground">{errorText()}</p>
            {view.kind === 'rejected' && (
              <details className="mb-4 text-muted-foreground">
                <summary className="cursor-pointer py-1.5 text-sm pointer-coarse:py-3">{t('techDetail')}</summary>
                <p className="text-xs [overflow-wrap:anywhere]">{view.message}</p>
              </details>
            )}
            <div className="flex gap-4">
              <Link to="/jobs" className={LINK}>{t('magnetOpenJobs')}</Link>
              <Link to="/settings?section=magnet" className={LINK}>{t('magnetOpenSettings')}</Link>
            </div>
          </>
        )}
      </div>
    </>
  )
}
