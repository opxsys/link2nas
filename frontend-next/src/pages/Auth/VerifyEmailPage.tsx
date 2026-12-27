import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import AuthShell from './AuthShell'
import { AuthLoginLink, AuthStatus } from './AuthParts'
import { getTokenStatus, confirmEmailVerification } from '@/api/auth'
import { useAppInfo } from '@/lib/useAppInfo'
import { useAuthI18n } from '@/i18n'

type Status = 'loading' | 'success' | 'error'

export default function VerifyEmailPage() {
  const [searchParams] = useSearchParams()
  const { appInfo } = useAppInfo()
  const { t } = useAuthI18n()
  const rawToken = searchParams.get('token') || ''
  const [status, setStatus] = useState<Status>('loading')

  useEffect(() => {
    if (!rawToken) { setStatus('error'); return }
    setStatus('loading')
    getTokenStatus(rawToken)
      .then((s) => {
        if (!s.valid || s.token_type !== 'email_verification') {
          setStatus('error')
          return
        }
        return confirmEmailVerification(rawToken)
      })
      .then((res) => { if (res !== undefined) setStatus('success') })
      .catch(() => setStatus('error'))
  }, [rawToken])

  const appName = appInfo.app_name || 'Link2NAS'

  return (
    <AuthShell appName={appName}>
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm">
        <h1 className="sr-only">{t('verifyEmailTitle')}</h1>

        {status === 'loading' && <AuthStatus tone="busy" text={t('verifyingEmail')} />}
        {status === 'success' && (
          <AuthStatus tone="success" text={t('emailVerified')}>
            <AuthLoginLink label={t('goToLogin')} back={false} />
          </AuthStatus>
        )}
        {status === 'error' && (
          <AuthStatus tone="error" text={t('invalidVerifyLink')}>
            <AuthLoginLink label={t('backToLogin')} />
          </AuthStatus>
        )}
      </div>
    </AuthShell>
  )
}
