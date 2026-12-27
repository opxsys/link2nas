import { useCallback, useEffect, useState } from 'react'
import { Loader2 } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import {
  getAdminNotificationSettings,
  saveAdminNotificationSettings,
} from '@/api/admin-notification-settings'
import Loading from '@/components/common/Loading'
import Notice from '@/components/common/Notice'
import ServerError from '@/components/common/ServerError'
import { useI18n } from '@/i18n'
import { FIELD } from '@/components/ui/field'
import { cn } from '@/lib/utils'

const DEFAULT_MAX_AGE_HOURS = 24
const INPUT = cn(FIELD, 'w-24')

export default function AdminNotifications() {
  const { t } = useI18n()
  const [maxAgeHours, setMaxAgeHours] = useState(DEFAULT_MAX_AGE_HOURS)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)
  const [failed, setFailed] = useState<'adminNotificationsLoadFailed' | 'saveFailed'>('saveFailed')

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const settings = await getAdminNotificationSettings()
      setMaxAgeHours(settings.event_policy.max_age_hours)
    } catch (err) {
      setFailed('adminNotificationsLoadFailed')
      setError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  async function save(event: React.FormEvent) {
    event.preventDefault()
    setSaving(true)
    setSaved(false)
    setError(null)
    try {
      const settings = await saveAdminNotificationSettings({
        event_policy: { max_age_hours: maxAgeHours },
      })
      setMaxAgeHours(settings.event_policy.max_age_hours)
      setSaved(true)
    } catch (err) {
      setFailed('saveFailed')
      setError(err instanceof Error ? err.message : '')
    } finally {
      setSaving(false)
    }
  }

  if (loading) return <Loading label={t('loading')} />

  return (
    <SectionCard title={t('adminNotificationsTitle')} description={t('adminNotificationsDesc')}>
      <form onSubmit={save} className="flex flex-col gap-5">
        <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
          <div className="min-w-48 flex-1">
            <label htmlFor="notification-event-max-age" className="text-sm font-medium text-foreground">
              {t('adminNotificationMaxAge')}
            </label>
            <p className="mt-1 max-w-2xl text-xs text-muted-foreground">{t('adminNotificationMaxAgeHelp')}</p>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <input
              id="notification-event-max-age"
              type="number"
              min={1}
              max={720}
              required
              value={maxAgeHours}
              disabled={saving}
              className={INPUT}
              onChange={(event) => { setMaxAgeHours(Number(event.target.value)); setSaved(false) }}
            />
            <span className="text-xs text-muted-foreground">{t('unitHours')}</span>
          </div>
        </div>
        <div><Button type="submit" size="sm" disabled={saving || maxAgeHours < 1 || maxAgeHours > 720}>{saving && <Loader2 size={13} className="mr-1.5 animate-spin" />}{t('adminSaveSettings')}</Button></div>
        {saved && <Notice tone="success" text={t('adminNotificationsSaved')} />}
        {error !== null && <ServerError raw={error} fallback={t(failed)} />}
      </form>
    </SectionCard>
  )
}
