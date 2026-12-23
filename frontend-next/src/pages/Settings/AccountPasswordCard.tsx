import { useState, useRef, useEffect } from 'react'
import { Loader2, Info, CheckCircle2, X } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { changePassword } from '@/api/me'
import { ApiError } from '@/api/client'
import { useI18n } from '@/i18n'
import { invalidateMe } from '@/lib/useMe'

const INPUT = 'h-9 w-full rounded-md border border-input bg-background px-3 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-ring disabled:opacity-50'
const LABEL = 'mb-1.5 block text-xs font-medium text-foreground'

interface Props {
  singleUserMode: boolean
}

export default function AccountPasswordCard({ singleUserMode }: Props) {
  const { t } = useI18n()
  const [currentPw, setCurrentPw] = useState('')
  const [newPw, setNewPw] = useState('')
  const [confirmPw, setConfirmPw] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)
  const successTimer = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => () => { if (successTimer.current) clearTimeout(successTimer.current) }, [])

  async function handleSave() {
    setError(null)
    if (!currentPw) { setError(t('currentPasswordRequired')); return }
    if (!newPw)     { setError(t('newPasswordRequired')); return }
    if (newPw !== confirmPw) { setError(t('passwordMismatch')); return }

    setSaving(true)
    setSaved(false)
    try {
      await changePassword({ current_password: currentPw, new_password: newPw })
      setCurrentPw('')
      setNewPw('')
      setConfirmPw('')
      setSaved(true)
      invalidateMe()
      if (successTimer.current) clearTimeout(successTimer.current)
      successTimer.current = setTimeout(() => setSaved(false), 4000)
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('passwordChangeFailed'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <SectionCard title={t('sectionChangePassword')}>
      {singleUserMode ? (
        <div className="flex items-start gap-2 rounded-md bg-muted/50 p-3 text-sm text-muted-foreground">
          <Info size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
          {t('singleUserModeNote')}
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="sm:col-span-2 sm:max-w-xs">
              <label htmlFor="acc-current-pw" className={LABEL}>{t('currentPassword')}</label>
              <input id="acc-current-pw" type="password" value={currentPw}
                onChange={(e) => setCurrentPw(e.target.value)}
                placeholder="••••••••" className={INPUT} autoComplete="current-password" />
            </div>
            <div>
              <label htmlFor="acc-new-pw" className={LABEL}>{t('newPassword')}</label>
              <input id="acc-new-pw" type="password" value={newPw}
                onChange={(e) => setNewPw(e.target.value)}
                placeholder="••••••••" className={INPUT} autoComplete="new-password" />
            </div>
            <div>
              <label htmlFor="acc-confirm-pw" className={LABEL}>{t('confirmNewPassword')}</label>
              <input id="acc-confirm-pw" type="password" value={confirmPw}
                onChange={(e) => setConfirmPw(e.target.value)}
                placeholder="••••••••" className={INPUT} autoComplete="new-password" />
            </div>
          </div>

          <div className="mt-4 flex flex-col gap-3 border-t border-border pt-4">
            <div>
              <Button size="sm" onClick={handleSave} disabled={saving}>
                {saving && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
                {t('changePasswordBtn')}
              </Button>
            </div>
            {saved && (
              <div className="flex items-center justify-between gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm text-emerald-700 dark:border-emerald-800 dark:bg-emerald-950 dark:text-emerald-400">
                <span className="flex items-center gap-2"><CheckCircle2 size={14} aria-hidden="true" /> {t('passwordChanged')}</span>
                <button onClick={() => setSaved(false)} className="shrink-0 opacity-60 hover:opacity-100" aria-label={t('dismiss')}>
                  <X size={14} aria-hidden="true" />
                </button>
              </div>
            )}
            {error && (
              <div className="flex items-center justify-between gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-700 dark:border-red-800 dark:bg-red-950 dark:text-red-400">
                <span>{error}</span>
                <button onClick={() => setError(null)} className="shrink-0 opacity-60 hover:opacity-100" aria-label={t('dismiss')}>
                  <X size={14} aria-hidden="true" />
                </button>
              </div>
            )}
          </div>
        </>
      )}
    </SectionCard>
  )
}
