import { useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import AuthShell from './AuthShell'
import { AuthLoginLink, AuthStatus } from './AuthParts'
import { confirmMagicLogin, storeToken } from '@/api/auth'
import { invalidateMe } from '@/lib/useMe'
import { useAppInfo } from '@/lib/useAppInfo'
import { useAuthI18n } from '@/i18n'

export default function MagicLoginConfirmPage() {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const { appInfo } = useAppInfo()
  const { t } = useAuthI18n()
  const [status, setStatus] = useState<'loading' | 'success' | 'error'>('loading')

  useEffect(() => {
    const rawToken = searchParams.get('token') || ''
    if (!rawToken) {
      setStatus('error')
      return
    }
    confirmMagicLogin(rawToken)
      .then(res => {
        storeToken(res.token)
        invalidateMe()
        setStatus('success')
        setTimeout(() => navigate('/', { replace: true }), 1200)
      })
      .catch(() => setStatus('error'))
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  const appName = appInfo.app_name || 'Link2NAS'

  return (
    <AuthShell appName={appName}>
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm">
        <h1 className="sr-only">{t('loginTitle')}</h1>
        {status === 'loading' && <AuthStatus tone="busy" text={t('confirmingLogin')} />}
        {status === 'success' && <AuthStatus tone="success" text={t('loginSuccess')} />}
        {status === 'error' && (
          <AuthStatus tone="error" text={t('invalidMagicLink')}>
            <AuthLoginLink label={t('backToLogin')} />
          </AuthStatus>
        )}
      </div>
    </AuthShell>
  )
}
