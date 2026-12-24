import { useEffect, useRef } from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import Modal from '@/components/common/Modal'
import { useAnnouncementBadge } from '@/context/AnnouncementBadgeContext'
import { useNavEntries } from '@/lib/useNavEntries'
import { cn } from '@/lib/utils'
import { useI18n } from '@/i18n'

/** The sections behind the "Menu" button. */
export default function MenuDialog({ onClose }: { onClose: () => void }) {
  const { more } = useNavEntries()
  const { count } = useAnnouncementBadge()
  const { pathname } = useLocation()
  const { t } = useI18n()
  const openedOn = useRef(pathname)

  // Also closes when the page changes without a click here (browser back).
  useEffect(() => {
    if (pathname !== openedOn.current) onClose()
  }, [pathname, onClose])

  return (
    <Modal title={t('navMenu')} onClose={onClose} size="sm">
      <nav aria-label={t('navSections')} className="flex flex-col gap-1 p-2">
        {more.map(({ to, i18nKey, icon: Icon }) => {
          const unread = to === '/announcements' ? count : 0
          return (
            <NavLink
              key={to}
              to={to}
              onClick={onClose}
              className={({ isActive }) =>
                cn(
                  'flex min-h-11 items-center gap-3 rounded-md px-3 text-sm text-foreground transition-colors hover:bg-accent',
                  isActive && 'bg-primary-soft font-semibold text-primary',
                )
              }
            >
              <Icon size={18} aria-hidden="true" className="shrink-0" />
              <span className="min-w-0 flex-1 truncate">{t(i18nKey)}</span>
              {unread > 0 && (
                <span className="rounded-full bg-primary px-1.5 py-0.5 text-xs font-semibold text-primary-foreground">
                  {unread}
                  <span className="sr-only"> {t('navUnread')}</span>
                </span>
              )}
            </NavLink>
          )
        })}
      </nav>
    </Modal>
  )
}
