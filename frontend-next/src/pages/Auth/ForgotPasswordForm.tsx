import { useState } from 'react'
import { ArrowLeft, Loader2, CheckCircle2, MailX } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { requestPasswordReset } from '@/api/auth'
import { useAuthI18n } from '@/i18n'
import type { AuthView } from './auth.types'
import Notice from '@/components/common/Notice'
import { useAuthSay } from '@/lib/serverMessages/useAuthSay'
import { AuthField, AUTH_LINK } from './AuthParts'

interface Props {
  smtpAvailable: boolean
  onSetView: (v: AuthView) => void
}

export default function ForgotPasswordForm({ smtpAvailable, onSetView }: Props) {
  const { t } = useAuthI18n()
  const [email, setEmail] = useState('')
  const [loading, setLoading] = useState(false)
  const [sent, setSent] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const say = useAuthSay()
  const [missing, setMissing] = useState(false)

  if (!smtpAvailable) {
    return (
      <div>
        <button type="button" onClick={() => onSetView('login')} className={`mb-4 ${AUTH_LINK}`}>
          <ArrowLeft size={14} aria-hidden="true" /> {t('back')}
        </button>
        <div className="flex items-start gap-3 rounded-md border border-border bg-muted/50 p-4">
          <MailX size={16} className="mt-0.5 shrink-0 text-muted-foreground" aria-hidden="true" />
          <p className="text-sm text-muted-foreground">{t('smtpUnavailable')}</p>
        </div>
      </div>
    )
  }

  if (sent) {
    return (
      <div className="py-2">
        <div className="mb-3 flex items-center gap-2 text-sm font-medium text-foreground">
          <CheckCircle2 size={16} className="text-success" aria-hidden="true" />
          {t('sentTitle')}
        </div>
        <p className="mb-6 text-sm text-muted-foreground">{t('resetEmailSent')}</p>
        <button type="button" onClick={() => onSetView('login')} className={`${AUTH_LINK}`}>
          <ArrowLeft size={14} aria-hidden="true" /> {t('backToLogin')}
        </button>
      </div>
    )
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    setMissing(!email.trim())
    if (!email.trim()) return
    setLoading(true)
    try {
      await requestPasswordReset(email.trim())
      setSent(true)
    } catch (err) {
      setError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }

  return (
    <form onSubmit={handleSubmit} noValidate>
      <button type="button" onClick={() => onSetView('login')} className={`mb-4 ${AUTH_LINK}`}>
        <ArrowLeft size={14} aria-hidden="true" /> {t('back')}
      </button>
      <h1 className="mb-6 text-lg font-semibold text-foreground">{t('forgotPassword')}</h1>

      <AuthField id="forgot-email" label={t('email')} type="email" autoComplete="email" value={email}
        onChange={e => setEmail(e.target.value)} disabled={loading} className="mb-5"
        error={missing ? t('emailRequired') : undefined} />

      {error !== null && <Notice className="mb-4" tone="error" {...say(error, t('requestFailed'))} />}

      <Button type="submit" className="w-full" disabled={loading}>
        {loading && <Loader2 size={14} className="mr-2 animate-spin" aria-hidden="true" />}
        {t('sendResetLink')}
      </Button>
    </form>
  )
}
