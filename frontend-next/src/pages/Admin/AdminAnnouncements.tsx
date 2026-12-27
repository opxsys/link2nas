import { useState, useEffect, useCallback, useRef } from 'react'
import { Loader2, Plus } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import Notice from '@/components/common/Notice'
import Loading from '@/components/common/Loading'
import { useSay } from '@/lib/serverMessages/useSay'
import AdminAnnouncementRow from './AdminAnnouncementRow'
import { useI18n } from '@/i18n'
import {
  listAnnouncements, deleteAnnouncement,
  getAnnouncementSystemSettings, saveAnnouncementSystemSettings,
} from '@/api/admin-announcements'
import type { RealAnnouncement } from './admin.types'
import AdminAnnouncementForm from './AdminAnnouncementForm'
import AdminAnnouncementTracking from './AdminAnnouncementTracking'
import { emitAnnouncementsChanged } from '@/lib/announcementEvents'
import { invalidateMe } from '@/lib/useMe'

type View = 'list' | 'form' | 'tracking'

interface Props {
  openCreate?: boolean
}

export default function AdminAnnouncements({ openCreate }: Props) {
  const { t } = useI18n()
  const say = useSay()
  const [toggleError, setToggleError] = useState<string | null>(null)
  const [systemEnabled, setSystemEnabled] = useState<boolean | null>(null)
  const [savingToggle, setSavingToggle] = useState(false)

  const [items, setItems] = useState<RealAnnouncement[]>([])
  const [loading, setLoading] = useState(true)
  const [fetchError, setFetchError] = useState<string | null>(null)
  const [deleteError, setDeleteError] = useState<string | null>(null)
  const [view, setView] = useState<View>(openCreate ? 'form' : 'list')
  const [editingAnn, setEditingAnn] = useState<RealAnnouncement | null>(null)
  const [trackingId, setTrackingId] = useState<string | null>(null)
  const [pendingDeleteId, setPendingDeleteId] = useState<string | null>(null)
  const [deleting, setDeleting] = useState(false)
  const [banner, setBanner] = useState<string | null>(null)
  const successTimer = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => {
    getAnnouncementSystemSettings()
      .then((s) => setSystemEnabled(s.enabled))
      .catch(() => setSystemEnabled(true))
  }, [])

  const load = useCallback(async () => {
    setLoading(true)
    setFetchError(null)
    try {
      setItems(await listAnnouncements())
    } catch (err) {
      setFetchError(err instanceof Error ? err.message : t('adminLoadAnnouncements'))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  async function handleToggleSystem() {
    if (systemEnabled === null || savingToggle) return
    const next = !systemEnabled
    setSavingToggle(true)
    setToggleError(null)
    try {
      const result = await saveAnnouncementSystemSettings({ enabled: next })
      setSystemEnabled(result.enabled)
      invalidateMe()
      emitAnnouncementsChanged()
    } catch (err) {
      // The switch stays where it was: say why.
      setToggleError(err instanceof Error ? err.message : t('saveFailed'))
    }
    finally { setSavingToggle(false) }
  }

  async function handleDeleteConfirm() {
    if (!pendingDeleteId) return
    setDeleting(true)
    setDeleteError(null)
    try {
      await deleteAnnouncement(pendingDeleteId)
      setItems((prev) => prev.filter((a) => a.id !== pendingDeleteId))
      setPendingDeleteId(null)
      emitAnnouncementsChanged()
      if (successTimer.current) clearTimeout(successTimer.current)
      setBanner(t('adminAnnDeleted'))
      successTimer.current = setTimeout(() => setBanner(null), 4000)
    } catch (err) {
      setDeleteError(err instanceof Error ? err.message : t('deleteFailed'))
    } finally {
      setDeleting(false)
    }
  }

  function handleFormSave(saved: RealAnnouncement) {
    const wasEdit = editingAnn !== null
    setItems((prev) => {
      const idx = prev.findIndex((a) => a.id === saved.id)
      return idx >= 0 ? prev.map((a) => (a.id === saved.id ? saved : a)) : [saved, ...prev]
    })
    setEditingAnn(null)
    setView('list')
    emitAnnouncementsChanged()
    if (successTimer.current) clearTimeout(successTimer.current)
    setBanner(`${t(wasEdit ? 'adminAnnUpdated' : 'adminAnnCreated')} ${saved.title}`)
    successTimer.current = setTimeout(() => setBanner(null), 4000)
  }

  // Form and tracking only accessible when system is enabled
  if (view === 'form' && systemEnabled !== false) {
    return <AdminAnnouncementForm ann={editingAnn} onSave={handleFormSave} onCancel={() => setView('list')} />
  }
  if (view === 'tracking' && trackingId && systemEnabled !== false) {
    return <AdminAnnouncementTracking id={trackingId} onBack={() => setView('list')} />
  }

  return (
    <div className="flex flex-col gap-4">
      {/* Global system toggle */}
      <SectionCard
        title={t('adminAnnSystemTitle')}
        description={t('adminAnnSystemDesc')}
      >
        <div className="flex flex-col gap-2">
          <div className="flex items-center gap-2">
            <button
              type="button"
              role="switch"
              aria-checked={systemEnabled ?? false}
              onClick={handleToggleSystem}
              disabled={systemEnabled === null || savingToggle}
              aria-label={t('adminToggleAnnouncementsSystem')}
              className="group inline-flex h-11 w-11 shrink-0 cursor-pointer items-center justify-center rounded-md focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring disabled:cursor-not-allowed disabled:opacity-50"
            >
              <span className={cn('inline-flex h-5 w-9 rounded-full border-2 border-transparent transition-colors', systemEnabled ? 'bg-primary' : 'bg-input')}>
                <span className={cn('h-4 w-4 rounded-full bg-background transition-transform', systemEnabled ? 'translate-x-4' : 'translate-x-0')} />
              </span>
            </button>
            <span className="text-sm font-medium text-foreground">
              {systemEnabled === null
                ? <Loader2 size={13} className="inline animate-spin" aria-hidden="true" />
                : systemEnabled ? t('badgeActive') : t('badgeDisabled')}
            </span>
          </div>
          {toggleError && <Notice tone="error" {...say(toggleError, t('saveFailed'))} onDismiss={() => setToggleError(null)} />}
        </div>
      </SectionCard>

      {systemEnabled === false && <Notice tone="warning" text={t('adminAnnSystemDisabledWarn')} />}

      {/* List — only when enabled */}
      {systemEnabled === true && (
        <SectionCard
          title={t('adminAnnListTitle')}
          description={t('adminAnnListDesc')}
          actions={
            <Button size="sm" variant="outline" className="gap-1.5" onClick={() => { setEditingAnn(null); setView('form') }}>
              <Plus size={13} aria-hidden="true" /> {t('adminNewAnnouncement')}
            </Button>
          }
        >
          {loading && <Loading label={t('loading')} />}
          {banner && (
            <Notice className="mb-2" tone="success" text={banner}
              onDismiss={() => { if (successTimer.current) clearTimeout(successTimer.current); setBanner(null) }} />
          )}
          {fetchError && (
            <Notice tone="error" {...say(fetchError, t('adminLoadAnnouncements'))}>
              <Button size="sm" variant="outline" onClick={load}>{t('retry')}</Button>
            </Notice>
          )}
          {deleteError && (
            <Notice className="mb-2" tone="error" {...say(deleteError, t('deleteFailed'))} onDismiss={() => setDeleteError(null)} />
          )}
          {!loading && !fetchError && items.length === 0 && (
            <p className="py-4 text-sm text-muted-foreground">{t('adminNoAnnouncements')}</p>
          )}
          {items.length > 0 && (
            <ul className="divide-y divide-border">
              {items.map((ann) => (
                <AdminAnnouncementRow
                  key={ann.id}
                  ann={ann}
                  confirming={pendingDeleteId === ann.id}
                  deleting={deleting}
                  onEdit={() => { setEditingAnn(ann); setView('form') }}
                  onTrack={() => { setTrackingId(ann.id); setView('tracking') }}
                  onDeleteAsk={() => { setPendingDeleteId(ann.id); setDeleteError(null) }}
                  onDeleteConfirm={handleDeleteConfirm}
                  onDeleteCancel={() => setPendingDeleteId(null)}
                />
              ))}
            </ul>
          )}
        </SectionCard>
      )}
    </div>
  )
}
