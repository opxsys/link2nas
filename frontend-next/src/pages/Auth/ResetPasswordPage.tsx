import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import AuthShell from './AuthShell'
import { validatePasswordResetToken, confirmPasswordReset } from '@/api/auth'
import { useAppInfo } from '@/lib/useAppInfo'
import { useAuthI18n } from '@/i18n'
import { ApiError } from '@/api/client'
import { useAuthSay } from '@/lib/serverMessages/useAuthSay'
import { AuthField, AuthLoginLink, AuthStatus } from './AuthParts'

type PageState = 'checking' | 'valid' | 'invalid' | 'done'

export default function ResetPasswordPage() {
  const [searchParams] = useSearchParams()
  const { appInfo } = useAppInfo()
  const { t } = useAuthI18n()
  const rawToken = searchParams.get('token') || ''

  const [pageState, setPageState] = useState<PageState>(() => rawToken ? 'checking' : 'invalid')
  const [password, setPassword] = useState('')
  const [confirmPw, setConfirmPw] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const say = useAuthSay()
  const [problem, setProblem] = useState<{ field: 'password' | 'confirm'; text: string } | null>(null)

  // Validate the token on mount — never consumes it
  useEffect(() => {
    if (!rawToken) return
    validatePasswordResetToken(rawToken)
      .then(() => setPageState('valid'))
      .catch(() => setPageState('invalid'))
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    const found = !password ? { field: 'password' as const, text: t('passwordRequired') }
      : password !== confirmPw ? { field: 'confirm' as const, text: t('passwordMismatch') }
      : null
    setProblem(found)
    if (found) return
    setSubmitting(true)
    try {
      await confirmPasswordReset({ token: rawToken, password })
      setPageState('done')
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : ''
      // Password policy errors contain "password"; token errors (used, expired) do not.
      if (msg.toLowerCase().includes('password')) {
        setProblem({ field: 'password', text: say(msg, t('resetFailed')).text })
      } else {
        setPageState('invalid')
      }
    } finally {
      setSubmitting(false)
    }
  }

  const appName = appInfo.app_name || 'Link2NAS'

  return (
    <AuthShell appName={appName}>
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm">
        {pageState !== 'valid' && <h1 className="sr-only">{t('resetPassword')}</h1>}

        {pageState === 'checking' && <AuthStatus tone="busy" text={t('validatingLink')} />}

        {pageState === 'invalid' && (
          <AuthStatus tone="error" text={t('invalidResetLink')}>
            <AuthLoginLink label={t('backToLogin')} />
          </AuthStatus>
        )}

        {pageState === 'done' && (
          <AuthStatus tone="success" text={t('passwordResetSuccess')}>
            <AuthLoginLink label={t('goToLogin')} back={false} />
          </AuthStatus>
        )}

        {pageState === 'valid' && (
          <form onSubmit={handleSubmit} noValidate>
            <h1 className="mb-6 text-lg font-semibold text-foreground">{t('resetPassword')}</h1>

            <AuthField id="reset-pw" label={t('newPassword')} type="password" autoComplete="new-password"
              value={password} onChange={e => setPassword(e.target.value)} disabled={submitting}
              error={problem?.field === 'password' ? problem.text : undefined} />
            <AuthField id="reset-confirm-pw" label={t('confirmNewPassword')} type="password" autoComplete="new-password"
              value={confirmPw} onChange={e => setConfirmPw(e.target.value)} disabled={submitting} className="mb-5"
              error={problem?.field === 'confirm' ? problem.text : undefined} />

            <Button type="submit" className="w-full" disabled={submitting}>
              {submitting && <Loader2 size={14} className="mr-2 animate-spin" aria-hidden="true" />}
              {submitting ? t('resettingPassword') : t('resetPassword')}
            </Button>
          </form>
        )}

      </div>
    </AuthShell>
  )
}
