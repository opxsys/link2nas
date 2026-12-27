import { useState, useEffect, useCallback } from 'react'
import Loading from '@/components/common/Loading'
import ServerError from '@/components/common/ServerError'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import AnnouncementItem from './AnnouncementItem'
import {
  listUserAnnouncements,
  markAnnouncementRead,
  acknowledgeAnnouncement,
  markAnnouncementOpened,
} from '@/api/announcements'
import type { UserAnnouncement } from '@/api/announcements'
import { emitAnnouncementsChanged } from '@/lib/announcementEvents'
import { useMe } from '@/lib/useMe'
import { useI18n } from '@/i18n'

export default function AnnouncementsUserView() {
  const { t } = useI18n()
  const { me } = useMe()
  const [items, setItems] = useState<UserAnnouncement[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [acting, setActing] = useState<Set<string>>(new Set())
  const [refusal, setRefusal] = useState<string | null>(null)

  const disabled = me !== null && me.announcements_enabled === false

  const load = useCallback(async () => {
    if (disabled) { setLoading(false); return }
    setLoading(true)
    setError(null)
    try {
      const announcements = await listUserAnnouncements()
      setItems(announcements)
      // Silent open tracking — mirrors legacy loadAnnouncements behavior
      for (const ann of announcements) {
        if (ann.track_open && !ann.user_status.opened_at) {
          markAnnouncementOpened(ann.id).catch(() => {})
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }, [disabled])

  useEffect(() => { load() }, [load])

  if (disabled) {
    return (
      <SectionCard title={t('navAnnouncements')} description={t('announcementsDesc')}>
        <p className="py-4 text-sm text-muted-foreground">{t('announcementsDisabled')}</p>
      </SectionCard>
    )
  }

  function startActing(id: string) {
    setActing(prev => { const s = new Set(prev); s.add(id); return s })
  }
  function stopActing(id: string) {
    setActing(prev => { const s = new Set(prev); s.delete(id); return s })
  }

  async function handleRead(id: string) {
    startActing(id)
    setRefusal(null)
    try {
      await markAnnouncementRead(id)
      setItems(prev => prev.map(a =>
        a.id === id ? { ...a, user_status: { ...a.user_status, read_at: new Date().toISOString() } } : a,
      ))
      emitAnnouncementsChanged()
    } catch (err) {
      setRefusal(err instanceof Error ? err.message : '')
    } finally {
      stopActing(id)
    }
  }

  async function handleAcknowledge(id: string) {
    startActing(id)
    setRefusal(null)
    try {
      await acknowledgeAnnouncement(id)
      setItems(prev => prev.map(a =>
        a.id === id ? { ...a, user_status: { ...a.user_status, acknowledged_at: new Date().toISOString() } } : a,
      ))
      emitAnnouncementsChanged()
    } catch (err) {
      setRefusal(err instanceof Error ? err.message : '')
    } finally {
      stopActing(id)
    }
  }

  return (
    <SectionCard title={t('annListTitle')}>
      {loading && <Loading label={t('loading')} />}
      {!loading && error !== null && (
        <ServerError raw={error} fallback={t('adminLoadAnnouncements')}>
          <Button size="sm" variant="outline" onClick={load}>{t('retry')}</Button>
        </ServerError>
      )}
      {refusal !== null && <ServerError className="mb-3" raw={refusal} fallback={t('adminActionFailed')} onDismiss={() => setRefusal(null)} />}
      {!loading && error === null && items.length === 0 && (
        <p className="py-4 text-sm text-muted-foreground">{t('noAnnouncements')}</p>
      )}
      {!loading && error === null && items.length > 0 && (
        <ul className="divide-y divide-border">
          {items.map((ann) => (
            <AnnouncementItem key={ann.id} ann={ann} busy={acting.has(ann.id)}
              onRead={() => handleRead(ann.id)} onAcknowledge={() => handleAcknowledge(ann.id)} />
          ))}
        </ul>
      )}
    </SectionCard>
  )
}
