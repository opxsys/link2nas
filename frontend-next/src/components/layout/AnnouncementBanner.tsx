import { useState, useEffect, useCallback } from 'react'
import { useLocation } from 'react-router-dom'
import { useMe } from '@/lib/useMe'
import { AlertCircle, AlertTriangle, Info, X, BookOpen, CheckSquare, ChevronDown, Loader2 } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import {
  listActiveAnnouncements,
  markAnnouncementRead,
  acknowledgeAnnouncement,
} from '@/api/announcements'
import type { UserAnnouncement } from '@/api/announcements'
import { subscribeAnnouncementsChanged, emitAnnouncementsChanged } from '@/lib/announcementEvents'
import { useI18n } from '@/i18n'
import { cn } from '@/lib/utils'
import type { TranslationKey } from '@/i18n'

// ── Severity display config ────────────────────────────────────────────────

interface SevStyle {
  wrapper:  string
  text:     string
  labelKey: TranslationKey
  Icon:     LucideIcon
}

const SEV: Record<string, SevStyle> = {
  critical: {
    wrapper:  'bg-destructive-soft border-destructive/30',
    text:     'text-destructive',
    labelKey: 'sevCritical',
    Icon:     AlertCircle,
  },
  warning: {
    wrapper:  'bg-warning-soft border-warning/30',
    text:     'text-warning',
    labelKey: 'sevWarning',
    Icon:     AlertTriangle,
  },
  info: {
    wrapper:  'bg-primary-soft border-primary/30',
    text:     'text-primary',
    labelKey: 'sevInfo',
    Icon:     Info,
  },
}

// ── Banner selection (mirrors legacy pickBannerAnnouncement) ───────────────

const SEVERITY_RANK: Record<string, number> = { critical: 0, warning: 1, info: 2 }

function pickBanner(items: UserAnnouncement[], dismissed: Set<string>): UserAnnouncement | null {
  const candidates = items.filter((a) => {
    if (!a.show_as_banner) return false
    if (dismissed.has(a.id)) return false
    if (a.require_acknowledgement) return !a.user_status.acknowledged_at
    return !a.user_status.read_at
  })
  if (!candidates.length) return null
  return [...candidates].sort((a, b) => {
    const ra = SEVERITY_RANK[a.severity] ?? 3
    const rb = SEVERITY_RANK[b.severity] ?? 3
    if (ra !== rb) return ra - rb
    return (b.created_at || '').localeCompare(a.created_at || '')
  })[0]
}

// ── Component ──────────────────────────────────────────────────────────────

export default function AnnouncementBanner() {
  const { t } = useI18n()
  const { pathname } = useLocation()
  const { me } = useMe()
  const [items, setItems] = useState<UserAnnouncement[]>([])
  const [dismissed, setDismissed] = useState<Set<string>>(new Set())
  const [acting, setActing] = useState(false)
  /** The announcement whose message is shown. */
  const [expanded, setExpanded] = useState<string | null>(null)

  const refresh = useCallback(() => {
    if (me?.announcements_enabled === false) { setItems([]); return }
    listActiveAnnouncements().then(setItems).catch(() => {})
  }, [me?.announcements_enabled])

  // Refetch on every navigation (AppShell never unmounts during SPA routing)
  useEffect(() => { refresh() }, [pathname, refresh])

  // Refetch when admin creates/edits/deletes or user reads/acknowledges elsewhere
  useEffect(() => subscribeAnnouncementsChanged(refresh), [refresh])

  const _banner = pickBanner(items, dismissed)
  if (!_banner) return null
  // Capture non-null type explicitly so async closures below are correctly typed.
  const banner: UserAnnouncement = _banner

  const style = SEV[banner.severity] ?? SEV.info
  const { Icon } = style
  const needsAck = banner.require_acknowledgement && !banner.user_status.acknowledged_at
  const needsRead = !banner.user_status.read_at

  function dismiss() {
    setDismissed((prev) => new Set([...prev, banner.id]))
  }

  async function handleRead() {
    if (acting) return
    setActing(true)
    try {
      await markAnnouncementRead(banner.id)
      const now = new Date().toISOString()
      setItems((prev) =>
        prev.map((a) =>
          a.id === banner.id
            ? { ...a, user_status: { ...a.user_status, read_at: now } }
            : a,
        ),
      )
      emitAnnouncementsChanged()
    } catch { /* non-critical — banner stays visible */ }
    finally { setActing(false) }
  }

  async function handleAcknowledge() {
    if (acting) return
    setActing(true)
    try {
      await acknowledgeAnnouncement(banner.id)
      const now = new Date().toISOString()
      setItems((prev) =>
        prev.map((a) =>
          a.id === banner.id
            ? {
                ...a,
                user_status: {
                  ...a.user_status,
                  read_at: a.user_status.read_at ?? now,
                  acknowledged_at: now,
                },
              }
            : a,
        ),
      )
      emitAnnouncementsChanged()
    } catch { /* non-critical */ }
    finally { setActing(false) }
  }

  const open = expanded === banner.id
  const action =
    'inline-flex min-h-8 items-center justify-center gap-1 rounded-md border border-current px-2 text-xs ' +
    'transition-colors hover:bg-card disabled:cursor-not-allowed disabled:opacity-50 pointer-coarse:min-h-11'
  const heading = (
    <>
      <span className="shrink-0 text-xs font-semibold">{t(style.labelKey)}</span>
      <span className={cn('min-w-0 font-medium', open ? 'break-words' : 'truncate')}>{banner.title}</span>
    </>
  )

  // One line: the message opens on demand, so that the page keeps its room.
  return (
    <div role="region" aria-label={t('ariaAnnouncementBanner')} className={`shrink-0 border-b ${style.wrapper} ${style.text}`}>
      <div className="flex flex-wrap items-center gap-x-2 px-3 py-1">
        <Icon size={15} className="shrink-0" aria-hidden="true" />

        {banner.body ? (
          <button
            type="button"
            onClick={() => setExpanded(open ? null : banner.id)}
            aria-expanded={open}
            className="flex min-h-8 min-w-0 grow basis-40 items-center gap-2 rounded-md text-left text-sm pointer-coarse:min-h-11"
          >
            {heading}
            <ChevronDown size={14} aria-hidden="true" className={cn('shrink-0 transition-transform', open && 'rotate-180')} />
          </button>
        ) : (
          <p className="flex min-w-0 grow basis-40 items-center gap-2 text-sm">{heading}</p>
        )}

        <div className="ml-auto flex shrink-0 items-center gap-1.5">
          {needsAck && (
            <button
              type="button"
              className={action}
              onClick={handleAcknowledge}
              disabled={acting}
              aria-label={`${t('annAcknowledge')}: ${banner.title}`}
            >
              {acting
                ? <Loader2 size={13} className="animate-spin" aria-hidden="true" />
                : <CheckSquare size={13} aria-hidden="true" />}
              {t('annAcknowledge')}
            </button>
          )}
          {!needsAck && needsRead && (
            <button
              type="button"
              className={cn(action, 'pointer-coarse:min-w-11')}
              onClick={handleRead}
              disabled={acting}
              aria-label={`${t('annMarkRead')}: ${banner.title}`}
            >
              {acting
                ? <Loader2 size={13} className="animate-spin" aria-hidden="true" />
                : <BookOpen size={13} aria-hidden="true" />}
              <span className="hidden sm:inline">{t('annMarkRead')}</span>
            </button>
          )}
          <button
            type="button"
            className="inline-flex h-8 w-8 items-center justify-center rounded-md transition-colors hover:bg-card pointer-coarse:h-11 pointer-coarse:w-11"
            onClick={dismiss}
            aria-label={`${t('ariaAnnDismiss')}: ${banner.title}`}
          >
            <X size={15} aria-hidden="true" />
          </button>
        </div>
      </div>

      {open && banner.body && (
        <p tabIndex={0} className="max-h-[30vh] overflow-y-auto whitespace-pre-line break-words px-3 pb-2 pl-9 text-sm">
          {banner.body}
        </p>
      )}
    </div>
  )
}
