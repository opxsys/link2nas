import { useEffect, useState } from 'react'
import { AuthStatus, AUTH_LINK } from './AuthParts'
import { identityProxyLogin } from '@/api/identity-proxy'
import { useAuthI18n } from '@/i18n'
import type { LoginUser } from '@/api/auth'

interface Props {
  label: string
  onSuccess: (token: string, user: LoginUser) => void
  onFallback: () => void
}

export default function IdentityProxyAutoLogin({ label, onSuccess, onFallback }: Props) {
  const { t } = useAuthI18n()
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    identityProxyLogin()
      .then(res => onSuccess(res.token, res.user))
      .catch(() => {
        setError(t('ipAutoLoginFailed'))
        setLoading(false)
      })
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  if (loading) return <AuthStatus tone="busy" text={label || t('ipAutoLoginSigning')} />

  return (
    <AuthStatus tone="error" text={error ?? t('ipAutoLoginFailed')}>
      <button type="button" onClick={onFallback} className={AUTH_LINK}>
        {t('ipFallbackToManual')}
      </button>
    </AuthStatus>
  )
}
