import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import AuthShell from './AuthShell'
import { getTokenStatus, acceptInvitation } from '@/api/auth'
import { useAppInfo } from '@/lib/useAppInfo'
import { useAuthI18n } from '@/i18n'
import { ApiError } from '@/api/client'
import { useAuthSay } from '@/lib/serverMessages/useAuthSay'
import { AuthField, AuthLoginLink, AuthStatus } from './AuthParts'

type PageState = 'checking' | 'invalid' | 'form' | 'done'

export default function InvitePage() {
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

  useEffect(() => {
    if (!rawToken) return
    getTokenStatus(rawToken)
      .then((status) => {
        if (!status.valid || status.token_type !== 'invitation') {
          setPageState('invalid')
        } else {
          setPageState('form')
        }
      })
      .catch(() => setPageState('invalid'))
  }, [rawToken])

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    const found = !password ? { field: 'password' as const, text: t('passwordRequired') }
      : password !== confirmPw ? { field: 'confirm' as const, text: t('passwordMismatch') }
      : null
    setProblem(found)
    if (found) return
    setSubmitting(true)
    try {
      await acceptInvitation({ token: rawToken, password })
      setPageState('done')
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : ''
      // Password policy errors contain "password"; token errors do not.
      if (msg.toLowerCase().includes('password')) {
        setProblem({ field: 'password', text: say(msg, t('activationFailed')).text })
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
        {pageState !== 'form' && <h1 className="sr-only">{t('acceptInviteTitle')}</h1>}

        {pageState === 'checking' && <AuthStatus tone="busy" text={t('validatingLink')} />}

        {pageState === 'invalid' && (
          <AuthStatus tone="error" text={t('invalidInviteLink')}>
            <AuthLoginLink label={t('backToLogin')} />
          </AuthStatus>
        )}

        {pageState === 'done' && (
          <AuthStatus tone="success" text={t('inviteAccepted')}>
            <AuthLoginLink label={t('goToLogin')} back={false} />
          </AuthStatus>
        )}

        {pageState === 'form' && (
          <form onSubmit={handleSubmit} noValidate>
            <h1 className="mb-6 text-lg font-semibold text-foreground">{t('acceptInviteTitle')}</h1>

            <AuthField id="invite-pw" label={t('newPassword')} type="password" autoComplete="new-password"
              value={password} onChange={e => setPassword(e.target.value)} disabled={submitting}
              error={problem?.field === 'password' ? problem.text : undefined} />
            <AuthField id="invite-confirm-pw" label={t('confirmNewPassword')} type="password" autoComplete="new-password"
              value={confirmPw} onChange={e => setConfirmPw(e.target.value)} disabled={submitting} className="mb-5"
              error={problem?.field === 'confirm' ? problem.text : undefined} />

            <Button type="submit" className="w-full" disabled={submitting}>
              {submitting && <Loader2 size={14} className="mr-2 animate-spin" aria-hidden="true" />}
              {submitting ? t('activatingAccount') : t('activateAccount')}
            </Button>
          </form>
        )}

      </div>
    </AuthShell>
  )
}
