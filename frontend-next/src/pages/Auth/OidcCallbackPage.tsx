import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import AuthShell from './AuthShell'
import { AuthLoginLink, AuthStatus } from './AuthParts'
import { completeOidcLogin, storeToken } from '@/api/auth'
import { invalidateMe } from '@/lib/useMe'
import { useAppInfo } from '@/lib/useAppInfo'
import { useAuthI18n } from '@/i18n'

export default function OidcCallbackPage() {
  const navigate = useNavigate()
  const { appInfo } = useAppInfo()
  const { t } = useAuthI18n()
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    completeOidcLogin()
      .then(res => {
        storeToken(res.token)
        invalidateMe()
        navigate(res.user.force_password_change ? '/settings' : '/', { replace: true })
      })
      .catch(() => {
        setError(t('oidcAuthFailed'))
      })
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  const appName = appInfo.app_name || 'Link2NAS'

  return (
    <AuthShell appName={appName}>
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm">
        {error ? (
          <AuthStatus tone="error" text={error}>
            <AuthLoginLink label={t('backToLogin')} />
          </AuthStatus>
        ) : (
          <AuthStatus tone="busy" text={t('oidcCompletingSignIn')} />
        )}
      </div>
    </AuthShell>
  )
}
