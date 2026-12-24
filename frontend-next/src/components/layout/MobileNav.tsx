import { useEffect, useLayoutEffect, useRef } from 'react'
import { NavLink, useLocation, useNavigate } from 'react-router-dom'
import { X } from 'lucide-react'
import { cn } from '@/lib/utils'
import { NAV_ITEMS } from '@/lib/nav'
import { useIntegrationSettings, resolveHomePath } from '@/lib/useIntegrationSettings'
import { useProwlarrSearchAvailable } from '@/lib/useProwlarrSearchAvailable'
import { useAnnouncementBadge } from '@/context/AnnouncementBadgeContext'
import { useAppInfo } from '@/lib/useAppInfo'
import { useMe } from '@/lib/useMe'
import { useI18n } from '@/i18n'

interface Props {
  open: boolean
  onClose: () => void
}

export default function MobileNav({ open, onClose }: Props) {
  const { settings: integrationSettings } = useIntegrationSettings()
  const { available: prowlarrAvailable } = useProwlarrSearchAvailable()
  const { count: announcementCount } = useAnnouncementBadge()
  const location = useLocation()
  const navigate = useNavigate()
  const { appInfo } = useAppInfo()
  const appName = appInfo.app_name || 'Link2NAS'
  const { me } = useMe()
  const { t } = useI18n()
  const isSuperAdmin = me?.role === 'super_admin'
  const singleUserMode = me?.single_user_mode === true
  const closeButtonRef = useRef<HTMLButtonElement>(null)
  const dialogRef = useRef<HTMLDialogElement>(null)

  const announcementsEnabled = me?.announcements_enabled !== false

  const visibleItems = NAV_ITEMS.filter((item) => {
    if (item.to === '/prowlarr' && !prowlarrAvailable) return false
    if (item.superAdminOnly && !isSuperAdmin) return false
    if (item.hideWhenAnnouncementsDisabled && !announcementsEnabled) return false
    if (item.hideInSingleUserMode && singleUserMode) return false
    return true
  })

  // Native modal window: the focus goes in, stays in and returns to the menu button.
  useLayoutEffect(() => {
    if (!open) return
    const opener = document.activeElement as HTMLElement | null
    const node = dialogRef.current
    node?.showModal()
    closeButtonRef.current?.focus()
    return () => {
      node?.close()
      if (opener?.isConnected) opener.focus()
    }
  }, [open])

  // Close when route changes (programmatic navigation)
  useEffect(() => {
    if (open) onClose()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.pathname])

  // Prevent body scroll while open
  useEffect(() => {
    document.body.style.overflow = open ? 'hidden' : ''
    return () => { document.body.style.overflow = '' }
  }, [open])

  if (!open) return null

  return (
    <dialog
      ref={dialogRef}
      id="mobile-nav"
      role="dialog"
      aria-modal="true"
      aria-label={t('ariaMobileNav')}
      onCancel={(event) => { event.preventDefault(); onClose() }}
      onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}
      className="on-sidebar m-0 h-dvh max-h-none w-64 max-w-[85vw] bg-sidebar p-0 text-sidebar-foreground"
    >
      <aside className="flex h-full flex-col overflow-x-hidden" aria-label={appName}>
        {/* Brand + close */}
        <div className="flex h-14 shrink-0 items-center justify-between border-b border-sidebar-border px-4">
          <button
            onClick={() => { navigate(resolveHomePath(integrationSettings)); onClose() }}
            className="flex-1 min-w-0 truncate text-left text-sm font-semibold tracking-wide text-sidebar-foreground transition-opacity hover:opacity-70 rounded pointer-coarse:min-h-11"
            aria-label={`${appName} — ${t('ariaGoHome')}`}
          >
            {appName}
          </button>
          <button
            ref={closeButtonRef}
            onClick={onClose}
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-sidebar-muted transition-colors hover:bg-sidebar-active hover:text-sidebar-foreground pointer-coarse:min-h-11 pointer-coarse:min-w-11"
            aria-label={t('ariaCloseNav')}
          >
            <X size={15} aria-hidden="true" />
          </button>
        </div>

        {/* Navigation */}
        <nav className="flex-1 overflow-y-auto py-3">
          <ul className="space-y-0.5 px-2">
            {visibleItems.map((item) => {
              const { to, i18nKey, icon: Icon, end } = item
              const badge = to === '/announcements' ? announcementCount : 0
              return (
                <li key={to}>
                  <NavLink
                    to={to}
                    end={end}
                    onClick={onClose}
                    className={({ isActive }) =>
                      cn(
                        'flex h-9 items-center gap-3 rounded-md px-3 text-sm text-sidebar-foreground transition-colors pointer-coarse:min-h-11',
                        'hover:bg-sidebar-active',
                        isActive && 'bg-sidebar-active font-semibold',
                      )
                    }
                  >
                    <Icon size={18} aria-hidden="true" className="shrink-0" />
                    <span className="truncate">{t(i18nKey)}</span>
                    {badge > 0 && (
                      <span className="ml-auto flex h-5 min-w-5 items-center justify-center rounded-full bg-sidebar-foreground px-1 text-[10px] font-semibold leading-none text-sidebar">
                        {badge > 99 ? '99+' : badge}
                      </span>
                    )}
                  </NavLink>
                </li>
              )
            })}
          </ul>
        </nav>
      </aside>
    </dialog>
  )
}
