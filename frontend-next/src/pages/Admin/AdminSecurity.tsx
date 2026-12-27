import { useState, useEffect, useCallback, useRef } from 'react'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { getSecuritySettings, saveSecuritySettings } from '@/api/admin-security'
import type { SecurityTokenTtl, SecurityPasswordPolicy } from './admin.types'
import AdminSecurityFields from './AdminSecurityFields'
import AdminSecurityAntiAbuse from './AdminSecurityAntiAbuse'
import { useMe } from '@/lib/useMe'
import ViewSwitch from '@/components/common/ViewSwitch'
import Loading from '@/components/common/Loading'
import ServerError from '@/components/common/ServerError'
import Notice from '@/components/common/Notice'
import { useI18n } from '@/i18n'

type SaveStatus = 'idle' | 'saving' | 'saved' | 'error'

const DEFAULT_TTL: SecurityTokenTtl = {
  invitation_ttl_hours: 48,
  password_reset_ttl_hours: 2,
  magic_login_ttl_minutes: 15,
  email_verification_ttl_hours: 24,
  session_inactivity_minutes: 30,
}

const DEFAULT_POLICY: SecurityPasswordPolicy = {
  min_length: 10,
  require_uppercase: false,
  require_lowercase: false,
  require_number: false,
  require_special: false,
}

export default function AdminSecurity() {
  const { t } = useI18n()
  const { me } = useMe()
  const singleUserMode = Boolean(me?.single_user_mode)
  const [tokenTtl, setTokenTtl] = useState<SecurityTokenTtl>(DEFAULT_TTL)
  const [passwordPolicy, setPasswordPolicy] = useState<SecurityPasswordPolicy>(DEFAULT_POLICY)
  const [loading, setLoading] = useState(true)
  const [fetchError, setFetchError] = useState<string | null>(null)
  const [view, setView] = useState<'rules' | 'limits'>('rules')
  const [saveStatus, setSaveStatus] = useState<SaveStatus>('idle')
  const [saveMessage, setSaveMessage] = useState('')
  const saveTimer = useRef<ReturnType<typeof setTimeout> | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setFetchError(null)
    try {
      const data = await getSecuritySettings()
      setTokenTtl(data.token_ttl)
      setPasswordPolicy(data.password_policy)
    } catch (err) {
      setFetchError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  function handleTokenTtl(key: keyof SecurityTokenTtl, value: number) {
    setTokenTtl((p) => ({ ...p, [key]: value }))
    if (saveStatus !== 'idle') { setSaveStatus('idle'); setSaveMessage('') }
  }

  function handlePasswordPolicy(key: keyof SecurityPasswordPolicy, value: boolean | number) {
    setPasswordPolicy((p) => ({ ...p, [key]: value }))
    if (saveStatus !== 'idle') { setSaveStatus('idle'); setSaveMessage('') }
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault()
    if (saveTimer.current) clearTimeout(saveTimer.current)
    setSaveStatus('saving')
    setSaveMessage('')
    try {
      const updated = await saveSecuritySettings({ token_ttl: tokenTtl, password_policy: passwordPolicy })
      setTokenTtl(updated.token_ttl)
      setPasswordPolicy(updated.password_policy)
      setSaveStatus('saved')
      setSaveMessage(t('adminSecSaved'))
      saveTimer.current = setTimeout(() => setSaveStatus('idle'), 4000)
    } catch (err) {
      setSaveStatus('error')
      setSaveMessage(err instanceof Error ? err.message : '')
    }
  }

  if (loading) return <Loading label={t('loading')} />

  if (fetchError !== null) {
    return (
      <ServerError raw={fetchError} fallback={t('adminLoadSecFailed')}>
        <Button size="sm" variant="outline" onClick={load}>{t('retry')}</Button>
      </ServerError>
    )
  }

  const busy = saveStatus === 'saving'

  // Without accounts there is only the rate limiting to look at.
  const shown = singleUserMode ? 'limits' : view

  return (
    <div className="flex flex-col gap-4">
      {!singleUserMode && (
        <ViewSwitch value={view} onChange={setView}
          views={[{ id: 'rules', label: t('adminSecViewRules') }, { id: 'limits', label: t('adminSecViewLimits') }]} />
      )}
      {shown === 'rules' && (
        <form onSubmit={handleSave} className="flex flex-col gap-4">
          <AdminSecurityFields
            tokenTtl={tokenTtl}
            passwordPolicy={passwordPolicy}
            disabled={busy}
            singleUserMode={singleUserMode}
            onTokenTtl={handleTokenTtl}
            onPasswordPolicy={handlePasswordPolicy}
          />

          <div className="flex flex-wrap items-center gap-3">
            <Button type="submit" size="sm" disabled={busy}>
              {busy && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
              {t('adminSaveSettings')}
            </Button>
          </div>
          {saveStatus === 'saved' && (
            <Notice tone="success" text={saveMessage}
              onDismiss={() => { if (saveTimer.current) clearTimeout(saveTimer.current); setSaveStatus('idle') }} />
          )}
          {saveStatus === 'error' && (
            <ServerError raw={saveMessage} fallback={t('saveFailed')}
              onDismiss={() => setSaveStatus('idle')} />
          )}
        </form>
      )}

      {shown === 'limits' && <AdminSecurityAntiAbuse />}
    </div>
  )
}
