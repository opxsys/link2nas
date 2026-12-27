import { useState, useEffect, useRef } from 'react'
import { Loader2 } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { getGeneralSettings, saveGeneralSettings } from '@/api/admin-settings'
import type { GeneralSettings } from './admin.types'
import Loading from '@/components/common/Loading'
import ServerError from '@/components/common/ServerError'
import Notice from '@/components/common/Notice'
import { useI18n } from '@/i18n'
import { FIELD } from '@/components/ui/field'

type SaveStatus = 'idle' | 'saving' | 'saved' | 'error'

const LABEL = 'mb-1.5 block text-xs font-medium text-foreground'
const INPUT = FIELD

export default function AdminGeneral() {
  const { t } = useI18n()
  const [settings, setSettings] = useState<GeneralSettings | null>(null)
  const [loading, setLoading] = useState(true)
  const [fetchError, setFetchError] = useState<string | null>(null)

  const [appName, setAppName] = useState('')
  const [appTagline, setAppTagline] = useState('')
  const [publicBaseUrl, setPublicBaseUrl] = useState('')
  const [saveStatus, setSaveStatus] = useState<SaveStatus>('idle')
  const [saveMessage, setSaveMessage] = useState('')
  const successTimer = useRef<ReturnType<typeof setTimeout> | null>(null)

  const busy = saveStatus === 'saving'

  function clearFeedback() {
    if (saveStatus !== 'idle') { setSaveStatus('idle'); setSaveMessage('') }
  }

  async function load() {
    setLoading(true)
    setFetchError(null)
    try {
      const data = await getGeneralSettings()
      setSettings(data)
      setAppName(data.app_name)
      setAppTagline(data.app_tagline)
      setPublicBaseUrl(data.public_base_url)
    } catch (err) {
      setFetchError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, []) // eslint-disable-line react-hooks/exhaustive-deps

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (successTimer.current) clearTimeout(successTimer.current)
    setSaveStatus('saving')
    setSaveMessage('')
    try {
      const updated = await saveGeneralSettings({
        app_name: appName.trim(),
        app_tagline: appTagline.trim(),
        public_base_url: publicBaseUrl.trim(),
      })
      setSettings(updated)
      setAppName(updated.app_name)
      setAppTagline(updated.app_tagline)
      setPublicBaseUrl(updated.public_base_url)
      setSaveStatus('saved')
      setSaveMessage(t('adminSettingsSaved'))
      successTimer.current = setTimeout(() => { setSaveStatus('idle'); setSaveMessage('') }, 4000)
    } catch (err) {
      setSaveStatus('error')
      setSaveMessage(err instanceof Error ? err.message : '')
    }
  }

  if (loading) return <Loading label={t('loading')} />

  if (fetchError !== null) {
    return (
      <ServerError raw={fetchError} fallback={t('adminLoadGeneralFailed')}>
        <Button size="sm" variant="outline" onClick={load}>{t('retry')}</Button>
      </ServerError>
    )
  }

  return (
    <SectionCard title={t('adminGeneralTitle')} description={t('adminGeneralDesc')}>
      <form onSubmit={handleSubmit} className="flex flex-col gap-5">
        <div>
          <label htmlFor="general-app-name" className={LABEL}>{t('adminAppNameLabel')}</label>
          <input
            id="general-app-name"
            type="text"
            value={appName}
            onChange={(e) => { clearFeedback(); setAppName(e.target.value) }}
            placeholder="Link2NAS"
            disabled={busy}
            className={INPUT}
          />
        </div>

        <div>
          <label htmlFor="general-app-tagline" className={LABEL}>{t('adminTaglineLabel')}</label>
          <input
            id="general-app-tagline"
            type="text"
            value={appTagline}
            onChange={(e) => { clearFeedback(); setAppTagline(e.target.value) }}
            placeholder={t('adminTaglinePlaceholder')}
            disabled={busy}
            className={INPUT}
          />
        </div>

        <div>
          <label htmlFor="general-public-url" className={LABEL}>{t('adminPublicBaseUrlLabel')}</label>
          <input
            id="general-public-url"
            type="url"
            value={publicBaseUrl}
            onChange={(e) => { clearFeedback(); setPublicBaseUrl(e.target.value) }}
            placeholder="https://link2nas.example.com"
            disabled={busy}
            className={INPUT}
          />
          <p className="mt-1 text-xs text-muted-foreground">{t('adminPublicBaseUrlHint')}</p>
          {settings?.effective_public_base_url && (
            <p className="mt-1 text-xs text-muted-foreground">
              {t('adminEffectiveUrl')} <span className="font-mono [overflow-wrap:anywhere]">{settings.effective_public_base_url}</span>
            </p>
          )}
        </div>

        <div>
          <Button type="submit" size="sm" disabled={busy}>
            {busy && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
            {t('saveChanges')}
          </Button>
        </div>

        {saveStatus === 'saved' && (
          <Notice tone="success" text={saveMessage}
            onDismiss={() => { if (successTimer.current) clearTimeout(successTimer.current); setSaveStatus('idle'); setSaveMessage('') }} />
        )}
        {saveStatus === 'error' && (
          <ServerError raw={saveMessage} fallback={t('saveFailed')}
            onDismiss={() => { setSaveStatus('idle'); setSaveMessage('') }} />
        )}
      </form>
    </SectionCard>
  )
}
