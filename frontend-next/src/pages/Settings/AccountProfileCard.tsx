import { useState, useEffect, useRef } from 'react'
import { CheckCircle2, AlertCircle, Loader2, X } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { updateMe, requestEmailVerification } from '@/api/me'
import { ApiError } from '@/api/client'
import type { MeProfile } from '@/api/me'
import { useI18n } from '@/i18n'
import { FIELD } from '@/components/ui/field'

const INPUT = FIELD
const LABEL = 'mb-1.5 block text-xs font-medium text-foreground'

interface Props {
  me: MeProfile
  onUpdate: (updated: MeProfile) => void
}

export default function AccountProfileCard({ me, onUpdate }: Props) {
  const { t } = useI18n()
  const [displayName, setDisplayName] = useState(me.display_name ?? '')
  const [email, setEmail] = useState(me.email)
  const [lang, setLang] = useState(me.preferred_language ?? '')
  const [receiveEmails, setReceiveEmails] = useState(me.receive_application_emails)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)
  const [verifySending, setVerifySending] = useState(false)
  const [verifyMsg, setVerifyMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const successTimer = useRef<ReturnType<typeof setTimeout> | null>(null)

  const LANGUAGES = [
    { value: '', label: t('langSystemDefault') },
    { value: 'en', label: t('langEnglish') },
    { value: 'fr', label: t('langFrench') },
  ]

  useEffect(() => {
    setDisplayName(me.display_name ?? '')
    setEmail(me.email)
    setLang(me.preferred_language ?? '')
    setReceiveEmails(me.receive_application_emails)
    setVerifyMsg(null)
  }, [me])

  useEffect(() => () => { if (successTimer.current) clearTimeout(successTimer.current) }, [])

  async function handleSave() {
    setSaving(true)
    setError(null)
    setSaved(false)
    try {
      const updated = await updateMe({
        display_name: displayName.trim() || null,
        email: email.trim(),
        preferred_language: lang || null,
        receive_application_emails: receiveEmails,
      })
      onUpdate(updated)
      setSaved(true)
      if (successTimer.current) clearTimeout(successTimer.current)
      successTimer.current = setTimeout(() => setSaved(false), 4000)
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('profileSaveFailed'))
    } finally {
      setSaving(false)
    }
  }

  async function handleRequestVerification() {
    setVerifySending(true)
    setVerifyMsg(null)
    try {
      const res = await requestEmailVerification()
      setVerifyMsg({ ok: res.ok, text: res.message ?? t('verificationEmailSent') })
    } catch (err) {
      setVerifyMsg({ ok: false, text: err instanceof ApiError ? err.message : t('saveFailed') })
    } finally {
      setVerifySending(false)
    }
  }

  const initials = (me.display_name || me.email).charAt(0).toUpperCase()
  const emailChanged = email.trim() !== me.email
  const roleLabel = me.role === 'super_admin' ? t('roleSuperAdmin') : me.role === 'user' ? t('roleUser') : me.role

  return (
    <SectionCard title={t('sectionProfile')}>
      {/* Avatar + identity row */}
      <div className="mb-5 flex items-center gap-4 border-b border-border pb-5">
        <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-full bg-primary/10 text-lg font-bold uppercase text-primary">
          {initials}
        </div>
        <div className="min-w-0">
          <p className="text-sm font-medium text-foreground">{me.display_name || me.email}</p>
          <div className="mt-1 flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center rounded-full border border-border bg-muted px-2 py-0.5 text-xs text-muted-foreground">
              {roleLabel}
            </span>
            {me.email_verified ? (
              <span className="inline-flex items-center gap-1 rounded-full border border-success/30 bg-success-soft px-2 py-0.5 text-xs text-success">
                <CheckCircle2 size={10} aria-hidden="true" /> {t('verified')}
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 rounded-full border border-warning/30 bg-warning-soft px-2 py-0.5 text-xs text-warning">
                <AlertCircle size={10} aria-hidden="true" /> {t('emailNotVerified')}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Editable fields */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div>
          <label htmlFor="acc-display-name" className={LABEL}>{t('labelDisplayName')}</label>
          <input id="acc-display-name" type="text" value={displayName}
            onChange={(e) => setDisplayName(e.target.value)} className={INPUT} disabled={saving} />
        </div>
        <div>
          <label htmlFor="acc-email" className={LABEL}>{t('email')}</label>
          <input id="acc-email" type="email" value={email}
            onChange={(e) => setEmail(e.target.value)} className={INPUT} disabled={saving} />
          {emailChanged && !me.single_user_mode && (
            <p className="mt-1 text-xs text-warning">
              {t('emailChangedNote')}
            </p>
          )}
        </div>

        <div>
          <label htmlFor="acc-lang" className={LABEL}>{t('labelPreferredLang')}</label>
          <select id="acc-lang" value={lang}
            onChange={(e) => setLang(e.target.value)} disabled={saving}
            className="h-9 w-full rounded-md border border-input bg-card px-3 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-ring disabled:opacity-50 pointer-coarse:min-h-11">
            {LANGUAGES.map((l) => <option key={l.value} value={l.value}>{l.label}</option>)}
          </select>
        </div>

        {!me.single_user_mode && me.announcements_enabled && me.email_sending_available && (
          <div className="sm:col-span-1">
            <label className="flex cursor-pointer items-center gap-2 text-sm text-foreground">
              <input type="checkbox" checked={receiveEmails} disabled={saving}
                onChange={(e) => setReceiveEmails(e.target.checked)}
                className="h-4 w-4 shrink-0 rounded border-input accent-primary disabled:opacity-50" />
              {t('labelReceiveEmails')}
            </label>
            <p className="mt-1 text-xs text-muted-foreground">{t('hintReceiveEmails')}</p>
          </div>
        )}

        <p className="text-xs text-muted-foreground sm:col-span-2">
          {t('roleAdminNote')}
          {me.last_login_at && (
            <> · {t('lastLogin')} {new Date(me.last_login_at).toLocaleString()}</>
          )}
        </p>
      </div>

      {/* Email verification action */}
      {!me.email_verified && (
        <div className="mt-4 rounded-md border border-warning/30 bg-warning-soft p-3">
          <p className="text-xs text-warning">
            {t('emailNotVerifiedNote')}
          </p>
          <div className="mt-2">
            <Button size="sm" variant="outline"
              onClick={handleRequestVerification}
              disabled={verifySending || !me.email_sending_available}>
              {verifySending && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
              {t('sendVerificationEmail')}
            </Button>
            {!me.email_sending_available && (
              <p className="mt-1.5 text-xs text-warning">
                {t('smtpNotConfiguredAdmin')}
              </p>
            )}
          </div>
        </div>
      )}
      {verifyMsg && (
        <div className={`mt-3 flex items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs ${
          verifyMsg.ok
            ? 'border-success/30 bg-success-soft text-success'
            : 'border-destructive/30 bg-destructive-soft text-destructive'
        }`}>
          <span className="flex items-center gap-1.5">
            {verifyMsg.ok
              ? <CheckCircle2 size={12} aria-hidden="true" />
              : <AlertCircle size={12} aria-hidden="true" />}
            {verifyMsg.text}
          </span>
          <button onClick={() => setVerifyMsg(null)} className="shrink-0 opacity-60 hover:opacity-100" aria-label={t('dismiss')}>
            <X size={13} aria-hidden="true" />
          </button>
        </div>
      )}

      {/* Footer */}
      <div className="mt-4 flex flex-col gap-3 border-t border-border pt-4">
        <div>
          <Button size="sm" onClick={handleSave} disabled={saving}>
            {saving && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
            {t('saveProfile')}
          </Button>
        </div>
        {saved && (
          <div className="flex items-center justify-between gap-2 rounded-md border border-success/30 bg-success-soft px-3 py-2 text-sm text-success">
            <span className="flex items-center gap-2"><CheckCircle2 size={14} aria-hidden="true" /> {t('profileSaved')}</span>
            <button onClick={() => setSaved(false)} className="shrink-0 opacity-60 hover:opacity-100" aria-label={t('dismiss')}>
              <X size={14} aria-hidden="true" />
            </button>
          </div>
        )}
        {error && (
          <div className="flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive-soft px-3 py-2 text-sm text-destructive">
            <span>{error}</span>
            <button onClick={() => setError(null)} className="shrink-0 opacity-60 hover:opacity-100" aria-label={t('dismiss')}>
              <X size={14} aria-hidden="true" />
            </button>
          </div>
        )}
      </div>
    </SectionCard>
  )
}
