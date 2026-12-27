import { useState } from 'react'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { createFirstAdmin, login } from '@/api/auth'
import { useAuthI18n } from '@/i18n'
import type { LoginUser } from '@/api/auth'
import Notice from '@/components/common/Notice'
import { useAuthSay } from '@/lib/serverMessages/useAuthSay'
import { AuthField } from './AuthParts'

interface Props {
  onSuccess: (token: string, user: LoginUser) => void
}

export default function SetupForm({ onSuccess }: Props) {
  const { t, lang, setLang } = useAuthI18n()
  const [displayName, setDisplayName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPw, setConfirmPw] = useState('')
  const [loading, setLoading] = useState(false)
  const say = useAuthSay()
  const [problem, setProblem] = useState<{ field?: 'email' | 'password' | 'confirm'; text: string } | null>(null)
  const [refusal, setRefusal] = useState<string | null>(null)

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setRefusal(null)
    const found = !email.trim() ? { field: 'email' as const, text: t('emailRequired') }
      : !password ? { field: 'password' as const, text: t('passwordRequired') }
      : password !== confirmPw ? { field: 'confirm' as const, text: t('passwordMismatch') }
      : null
    setProblem(found)
    if (found) return
    setLoading(true)
    try {
      await createFirstAdmin({
        email: email.trim(),
        password,
        display_name: displayName.trim() || null,
        preferred_language: lang,
      })
      const res = await login(email.trim(), password)
      onSuccess(res.token, res.user)
    } catch (err) {
      const raw = err instanceof Error ? err.message : ''
      // A rule the password breaks belongs under the password.
      if (/password must/i.test(raw)) setProblem({ field: 'password', text: say(raw, t('setupFailed')).text })
      else setRefusal(raw)
    } finally {
      setLoading(false)
    }
  }

  return (
    <form onSubmit={handleSubmit} noValidate>
      <h1 className="mb-1 text-lg font-semibold text-foreground">{t('setupTitle')}</h1>
      <p className="mb-6 text-sm text-muted-foreground">{t('setupSubtitle')}</p>

      <AuthField id="setup-name" label={t('displayName')} type="text" autoComplete="name"
        value={displayName} onChange={e => setDisplayName(e.target.value)} disabled={loading} />
      <AuthField id="setup-email" label={t('email')} type="email" autoComplete="email"
        value={email} onChange={e => setEmail(e.target.value)} disabled={loading}
        error={problem?.field === 'email' ? problem.text : undefined} />
      <AuthField id="setup-pw" label={t('password')} type="password" autoComplete="new-password"
        value={password} onChange={e => setPassword(e.target.value)} disabled={loading}
        error={problem?.field === 'password' ? problem.text : undefined} />
      <AuthField id="setup-confirm-pw" label={t('confirmPassword')} type="password" autoComplete="new-password"
        value={confirmPw} onChange={e => setConfirmPw(e.target.value)} disabled={loading}
        error={problem?.field === 'confirm' ? problem.text : undefined} />

      <div className="mb-5">
        <p id="setup-language" className="mb-1.5 text-xs font-medium text-foreground">{t('language')}</p>
        <div role="group" aria-labelledby="setup-language" className="flex gap-2">
          {(['fr', 'en'] as const).map(code => (
            <button
              key={code}
              type="button"
              onClick={() => setLang(code)}
              aria-pressed={lang === code}
              className={cn(
                'rounded-md border px-3 py-1.5 text-sm transition-colors pointer-coarse:min-h-11',
                lang === code
                  ? 'border-primary bg-primary text-primary-foreground'
                  : 'border-border text-muted-foreground hover:bg-accent hover:text-foreground',
              )}
            >
              {code === 'fr' ? 'Français' : 'English'}
            </button>
          ))}
        </div>
      </div>

      {refusal !== null && <Notice className="mb-4" tone="error" {...say(refusal, t('setupFailed'))} />}

      <Button type="submit" className="w-full" disabled={loading}>
        {loading && <Loader2 size={14} className="mr-2 animate-spin" aria-hidden="true" />}
        {loading ? t('creatingAdmin') : t('createAdmin')}
      </Button>
    </form>
  )
}
