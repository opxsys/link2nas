import { useState, useEffect, useCallback, useRef } from 'react'
import { Loader2 } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { getRestartCooldowns, saveRestartCooldowns } from '@/api/admin-settings'
import type { RestartCooldowns } from './admin.types'
import Loading from '@/components/common/Loading'
import ServerError from '@/components/common/ServerError'
import Notice from '@/components/common/Notice'
import { useI18n } from '@/i18n'
import type { TranslationKey } from '@/i18n'
import { FIELD } from '@/components/ui/field'
import { cn } from '@/lib/utils'

type SaveStatus = 'idle' | 'saving' | 'saved' | 'error'

const INPUT = cn(FIELD, 'w-28')
const LABEL = 'text-sm font-medium text-foreground'
const HINT = 'text-xs text-muted-foreground'

export default function AdminTimeouts() {
  const { t } = useI18n()

  const FIELDS: { key: keyof RestartCooldowns; labelKey: TranslationKey; hintKey: TranslationKey }[] = [
    { key: 'default_seconds',    labelKey: 'adminDefaultCooldown', hintKey: 'adminDefaultCooldownHint' },
    { key: 'realdebrid_seconds', labelKey: 'adminRdCooldown',      hintKey: 'adminRdCooldownHint'      },
    { key: 'alldebrid_seconds',  labelKey: 'adminAdCooldown',      hintKey: 'adminAdCooldownHint'      },
  ]
  const [values, setValues] = useState<RestartCooldowns>({
    default_seconds: 10,
    realdebrid_seconds: 60,
    alldebrid_seconds: 8,
  })
  const [loading, setLoading] = useState(true)
  const [fetchError, setFetchError] = useState<string | null>(null)
  const [saveStatus, setSaveStatus] = useState<SaveStatus>('idle')
  const [saveMessage, setSaveMessage] = useState('')
  const saveTimer = useRef<ReturnType<typeof setTimeout> | null>(null)

  const busy = saveStatus === 'saving'

  const load = useCallback(async () => {
    setLoading(true)
    setFetchError(null)
    try {
      setValues(await getRestartCooldowns())
    } catch (err) {
      setFetchError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  useEffect(() => {
    return () => {
      if (saveTimer.current) clearTimeout(saveTimer.current)
    }
  }, [])

  function clearFeedback() {
    if (saveStatus !== 'idle') {
      setSaveStatus('idle')
      setSaveMessage('')
    }
  }

  function handleChange(key: keyof RestartCooldowns, raw: string) {
    const parsed = parseInt(raw, 10)
    setValues((prev) => ({ ...prev, [key]: Number.isFinite(parsed) ? parsed : 0 }))
    clearFeedback()
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()

    if (saveTimer.current) clearTimeout(saveTimer.current)

    setSaveStatus('saving')
    setSaveMessage('')

    try {
      const updated = await saveRestartCooldowns(values)
      setValues(updated)
      setSaveStatus('saved')
      setSaveMessage(t('adminTimeoutsSaved'))
      saveTimer.current = setTimeout(() => {
        setSaveStatus('idle')
        setSaveMessage('')
      }, 4000)
    } catch (err) {
      setSaveStatus('error')
      setSaveMessage(err instanceof Error ? err.message : '')
    }
  }

  if (loading) return <Loading label={t('loading')} />

  if (fetchError !== null) {
    return (
      <ServerError raw={fetchError} fallback={t('adminLoadTimeoutsFailed')}>
        <Button size="sm" variant="outline" onClick={load}>{t('retry')}</Button>
      </ServerError>
    )
  }

  return (
    <SectionCard
      title={t('adminTimeoutsTitle')}
      description={t('adminTimeoutsDesc')}
    >
      <form onSubmit={handleSubmit} className="flex flex-col gap-6">
        <div className="grid gap-4 sm:grid-cols-3">
          {FIELDS.map(({ key, labelKey, hintKey }) => (
            <div key={key} className="flex flex-col gap-1.5">
              <label htmlFor={`timeout-${key}`} className={LABEL}>{t(labelKey)}</label>
              <div className="flex items-center gap-2">
                <input
                  id={`timeout-${key}`}
                  type="number"
                  min={0}
                  max={3600}
                  required
                  value={values[key]}
                  onChange={(e) => handleChange(key, e.target.value)}
                  disabled={busy}
                  className={INPUT}
                />
                <span className="text-sm text-muted-foreground">s</span>
              </div>
              <p className={HINT}>{t(hintKey)}</p>
            </div>
          ))}
        </div>

        <div className="flex flex-col gap-3">
          <div>
            <Button type="submit" size="sm" disabled={busy}>
              {busy && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
              {t('saveChanges')}
            </Button>
          </div>

          {saveStatus === 'saved' && (
            <Notice tone="success" text={saveMessage}
              onDismiss={() => { if (saveTimer.current) clearTimeout(saveTimer.current); setSaveStatus('idle'); setSaveMessage('') }} />
          )}

          {saveStatus === 'error' && (
            <ServerError raw={saveMessage} fallback={t('saveFailed')}
              onDismiss={() => { setSaveStatus('idle'); setSaveMessage('') }} />
          )}
        </div>
      </form>
    </SectionCard>
  )
}
