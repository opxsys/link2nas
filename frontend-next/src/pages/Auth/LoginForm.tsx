import { useState } from 'react'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { login } from '@/api/auth'
import { identityProxyLogin } from '@/api/identity-proxy'
import { useAuthI18n } from '@/i18n'
import type { LoginUser } from '@/api/auth'
import type { OidcPublicProvider } from '@/api/app-info'
import type { AuthView } from './auth.types'
import Notice from '@/components/common/Notice'
import { useAuthSay } from '@/lib/serverMessages/useAuthSay'
import { AuthField, AUTH_LINK } from './AuthParts'

interface Props {
  emailAvailable: boolean
  onSuccess: (token: string, user: LoginUser) => void
  onSetView: (v: AuthView) => void
  oidcProviders?: OidcPublicProvider[]
  identityProxyEnabled?: boolean
  identityProxyLabel?: string
}

export default function LoginForm({
  emailAvailable, onSuccess, onSetView, oidcProviders,
  identityProxyEnabled, identityProxyLabel,
}: Props) {
  const { t } = useAuthI18n()
  const say = useAuthSay()
  const [missing, setMissing] = useState<{ email?: boolean; password?: boolean }>({})
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [ipLoading, setIpLoading] = useState(false)
  const [ipError, setIpError] = useState<string | null>(null)

  const providers = oidcProviders ?? []
  const hasOidc = providers.length > 0
  const hasExternal = hasOidc || identityProxyEnabled

  async function handleIpLogin() {
    setIpError(null)
    setIpLoading(true)
    try {
      const res = await identityProxyLogin()
      onSuccess(res.token, res.user)
    } catch {
      setIpError(t('ipAutoLoginFailed'))
    } finally {
      setIpLoading(false)
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    const empty = { email: !email.trim(), password: !password }
    setMissing(empty)
    if (empty.email || empty.password) {
      document.getElementById(empty.email ? 'login-email' : 'login-password')?.focus()
      return
    }
    setLoading(true)
    try {
      const res = await login(email.trim(), password)
      onSuccess(res.token, res.user)
    } catch (err) {
      setError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }

  return (
    <form onSubmit={handleSubmit} noValidate>
      <h1 className="mb-1 text-lg font-semibold text-foreground">{t('loginTitle')}</h1>
      <p className="mb-6 text-sm text-muted-foreground">{t('loginSubtitle')}</p>

      <AuthField id="login-email" label={t('email')} type="email" autoComplete="email" value={email}
        onChange={e => setEmail(e.target.value)} disabled={loading}
        error={missing.email ? t('emailRequired') : undefined} />
      <AuthField id="login-password" label={t('password')} type="password" autoComplete="current-password" value={password}
        onChange={e => setPassword(e.target.value)} disabled={loading} className="mb-5"
        error={missing.password ? t('passwordRequired') : undefined} />

      {error !== null && <Notice className="mb-4" tone="error" {...say(error, t('signInFailed'))} />}

      <Button type="submit" className="w-full" disabled={loading}>
        {loading && <Loader2 size={14} className="mr-2 animate-spin" aria-hidden="true" />}
        {t('signIn')}
      </Button>

      {emailAvailable && (
        <div className="mt-4 flex flex-col items-center gap-2">
          <button type="button" onClick={() => onSetView('forgot-password')} className={AUTH_LINK}>
            {t('forgotPassword')}
          </button>
          <button type="button" onClick={() => onSetView('magic-login')} className={AUTH_LINK}>
            {t('magicLogin')}
          </button>
        </div>
      )}

      {hasExternal && (
        <>
          <div className="relative my-5 flex items-center">
            <div className="flex-1 border-t border-border" />
            <span className="mx-3 text-xs text-muted-foreground">{t('oidcOr')}</span>
            <div className="flex-1 border-t border-border" />
          </div>
          <div className="flex flex-col gap-2">
            {providers.map((provider) => (
              <Button
                key={provider.slug}
                type="button"
                variant="outline"
                className="w-full"
                disabled={loading || ipLoading}
                onClick={() => { window.location.href = `/api/v2/auth/oidc/${provider.slug}/initiate` }}
              >
                {provider.button_label || t('oidcSsoFallback')}
              </Button>
            ))}
            {identityProxyEnabled && (
              <>
                {ipError && <Notice tone="error" text={ipError} />}
                <Button
                  type="button"
                  variant="outline"
                  className="w-full"
                  disabled={loading || ipLoading}
                  onClick={handleIpLogin}
                >
                  {ipLoading && (
                    <Loader2 size={14} className="mr-2 animate-spin" aria-hidden="true" />
                  )}
                  {identityProxyLabel || t('ipSsoFallback')}
                </Button>
              </>
            )}
          </div>
        </>
      )}
    </form>
  )
}
