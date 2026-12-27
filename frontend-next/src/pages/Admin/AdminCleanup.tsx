import { useState, useEffect, useCallback, useRef } from 'react'
import { Loader2, Play } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { getCleanupSettings, saveCleanupSettings, runCleanupNow } from '@/api/admin-cleanup'
import type { CleanupRetention, CleanupRunResult } from './admin.types'
import Loading from '@/components/common/Loading'
import ServerError from '@/components/common/ServerError'
import Notice from '@/components/common/Notice'
import { useI18n } from '@/i18n'
import type { TranslationKey } from '@/i18n'
import { FIELD } from '@/components/ui/field'
import { cn } from '@/lib/utils'

const INPUT = cn(FIELD, 'w-24')

type SaveStatus = 'idle' | 'saving' | 'saved' | 'error'
type RunStatus = 'idle' | 'running' | 'done' | 'failed'

const DEFAULT_RETENTION: CleanupRetention = {
  torrent_tmp_days: 7,
  completed_jobs_days: 30,
  failed_jobs_days: 30,
  cancelled_jobs_days: 15,
  expired_tokens_days: 7,
}

export default function AdminCleanup() {
  const { t } = useI18n()

  const RETENTION_FIELDS: { key: keyof CleanupRetention; labelKey: TranslationKey; hint: string; max: number }[] = [
    { key: 'completed_jobs_days',  labelKey: 'adminCleanupCompletedJobs',  hint: '1–3650', max: 3650 },
    { key: 'failed_jobs_days',     labelKey: 'adminCleanupFailedJobs',     hint: '1–3650', max: 3650 },
    { key: 'cancelled_jobs_days',  labelKey: 'adminCleanupCancelledJobs',  hint: '1–3650', max: 3650 },
    { key: 'expired_tokens_days',  labelKey: 'adminCleanupExpiredTokens',  hint: '1–365',  max: 365  },
    { key: 'torrent_tmp_days',     labelKey: 'adminCleanupTempTorrents',   hint: '1–365',  max: 365  },
  ]

  const [retention, setRetention] = useState<CleanupRetention>(DEFAULT_RETENTION)
  const [loading, setLoading] = useState(true)
  const [fetchError, setFetchError] = useState<string | null>(null)
  const [saveStatus, setSaveStatus] = useState<SaveStatus>('idle')
  const [saveMessage, setSaveMessage] = useState('')
  const saveTimer = useRef<ReturnType<typeof setTimeout> | null>(null)

  const [runStatus, setRunStatus] = useState<RunStatus>('idle')
  const [runResult, setRunResult] = useState<CleanupRunResult | null>(null)
  const [runError, setRunError] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    setFetchError(null)
    try {
      const data = await getCleanupSettings()
      setRetention(data.retention)
    } catch (err) {
      setFetchError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  function handleChange(key: keyof CleanupRetention, value: number) {
    setRetention((prev) => ({ ...prev, [key]: value }))
    if (saveStatus !== 'idle') { setSaveStatus('idle'); setSaveMessage('') }
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault()
    if (saveTimer.current) clearTimeout(saveTimer.current)
    setSaveStatus('saving')
    setSaveMessage('')
    try {
      const updated = await saveCleanupSettings({ retention })
      setRetention(updated.retention)
      setSaveStatus('saved')
      setSaveMessage(t('adminCleanupSaved'))
      saveTimer.current = setTimeout(() => setSaveStatus('idle'), 4000)
    } catch (err) {
      setSaveStatus('error')
      setSaveMessage(err instanceof Error ? err.message : '')
    }
  }

  async function handleRun() {
    setRunStatus('running')
    setRunResult(null)
    setRunError('')
    try {
      const result = await runCleanupNow()
      setRunResult(result)
      setRunStatus('done')
    } catch (err) {
      setRunStatus('failed')
      setRunError(err instanceof Error ? err.message : '')
    }
  }

  function dismissRun() {
    setRunStatus('idle')
    setRunResult(null)
    setRunError('')
  }

  if (loading) return <Loading label={t('loading')} />

  if (fetchError !== null) {
    return (
      <ServerError raw={fetchError} fallback={t('adminLoadCleanupFailed')}>
        <Button size="sm" variant="outline" onClick={load}>{t('retry')}</Button>
      </ServerError>
    )
  }

  const busy = saveStatus === 'saving'

  return (
    <div className="flex flex-col gap-4">
      <SectionCard
        title={t('adminRetentionTitle')}
        description={t('adminRetentionDesc')}
      >
        <form onSubmit={handleSave} className="flex flex-col gap-5">
          {RETENTION_FIELDS.map(({ key, labelKey, hint, max }) => (
            <div key={key} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2">
              <label htmlFor={`cleanup-${key}`} className="text-sm text-foreground">
                {t(labelKey)}
                <span className="ml-1.5 text-xs text-muted-foreground">({hint} {t('unitDays')})</span>
              </label>
              <div className="flex shrink-0 items-center gap-2">
                <input
                  id={`cleanup-${key}`}
                  type="number"
                  className={INPUT}
                  value={retention[key]}
                  disabled={busy}
                  min={1}
                  max={max}
                  onChange={(e) => handleChange(key, Number(e.target.value))}
                />
                <span className="text-xs text-muted-foreground">{t('unitDays')}</span>
              </div>
            </div>
          ))}

          <div className="flex flex-col gap-3 pt-1">
            <div>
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
          </div>
        </form>
      </SectionCard>

      <SectionCard title={t('adminManualCleanupTitle')} description={t('adminManualCleanupDesc')}>
        <div className="flex flex-col gap-3">
          <div>
            <Button size="sm" variant="outline" onClick={handleRun} disabled={runStatus === 'running'}>
              {runStatus === 'running'
                ? <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />
                : <Play size={13} className="mr-1.5" aria-hidden="true" />}
              {t('adminRunCleanup')}
            </Button>
          </div>

          {runStatus === 'done' && runResult && (
            runResult.enabled ? (
              <Notice tone="success" text={t('adminCleanupDone')} onDismiss={dismissRun}>
                <ul className="w-full space-y-0.5 text-xs">
                  <li>{t('adminCleanupCompletedJobs')} : {runResult.completed_jobs_deleted} {t('adminCleanupRemoved')}</li>
                  <li>{t('adminCleanupFailedJobs')} : {runResult.failed_jobs_deleted} {t('adminCleanupRemoved')}</li>
                  <li>{t('adminCleanupCancelledJobs')} : {runResult.cancelled_jobs_deleted} {t('adminCleanupRemoved')}</li>
                  <li>{t('adminCleanupExpiredTokens')} : {runResult.tokens_deleted} {t('adminCleanupRemoved')}</li>
                  <li>{t('adminCleanupTempTorrents')} : {runResult.temp_files_deleted} {t('adminCleanupRemoved')}</li>
                </ul>
                {runResult.temp_files_errors.length > 0 && (
                  <div className="w-full text-xs text-warning">
                    <p>{t('adminTempFileErrors')}</p>
                    <ul className="space-y-0.5">
                      {runResult.temp_files_errors.map((msg, i) => <li key={i}>{msg}</li>)}
                    </ul>
                  </div>
                )}
              </Notice>
            ) : (
              <Notice tone="warning" text={t('adminCleanupIsDisabled')} onDismiss={dismissRun} />
            )
          )}

          {runStatus === 'failed' && (
            <ServerError raw={runError} fallback={t('cleanupFailed')} onDismiss={dismissRun} />
          )}
        </div>
      </SectionCard>
    </div>
  )
}
