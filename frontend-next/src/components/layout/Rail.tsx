import { Menu, PanelLeft } from 'lucide-react'
import { NavLink, useLocation } from 'react-router-dom'
import AccountMenu from './AccountMenu'
import BrandLink from './BrandLink'
import UnreadCount from './UnreadCount'
import { useAnnouncementBadge } from '@/context/AnnouncementBadgeContext'
import { useNavEntries } from '@/lib/useNavEntries'
import { cn } from '@/lib/utils'
import { useI18n } from '@/i18n'

interface RailProps {
  /** Bar at the bottom of the screen instead of a side column. */
  phone: boolean
  open: boolean
  onToggle: () => void
  menuOpen: boolean
  onOpenMenu: () => void
}

/** The three main entries and the "Menu" button, as a folding side column or a bottom bar. */
export default function Rail({ phone, open, onToggle, menuOpen, onOpenMenu }: RailProps) {
  const { main, more } = useNavEntries()
  const { count } = useAnnouncementBadge()
  const { pathname } = useLocation()
  const { t } = useI18n()
  const row = !phone && open
  // "Menu" stands for the pages it holds.
  const elsewhere = more.some((item) => pathname === item.to || pathname.startsWith(`${item.to}/`))
  const unread = more.some((item) => item.to === '/announcements') ? count : 0

  const entry = cn(
    'rounded-md text-sidebar-foreground transition-colors hover:bg-sidebar-active',
    row
      ? 'flex min-h-10 items-center gap-3 px-3 text-sm pointer-coarse:min-h-11'
      : 'flex min-h-14 min-w-0 flex-1 flex-col items-center justify-center gap-1 px-0.5 text-center text-xs md:flex-none',
  )
  const current = 'bg-sidebar-active font-semibold'

  const nav = (
    <nav aria-label={t('navMain')} className="flex gap-1 md:flex-col">
      {main.map(({ to, i18nKey, icon: Icon }) => (
        <NavLink key={to} to={to} className={({ isActive }) => cn(entry, isActive && current)}>
          <Icon size={18} aria-hidden="true" className="shrink-0" />
          <span className="max-w-full truncate">{t(i18nKey)}</span>
        </NavLink>
      ))}
      <button
        type="button"
        aria-haspopup="dialog"
        aria-expanded={menuOpen}
        aria-current={elsewhere ? 'true' : undefined}
        onClick={onOpenMenu}
        data-menu
        className={cn(entry, elsewhere && current)}
      >
        <span className="relative shrink-0">
          <Menu size={18} aria-hidden="true" />
          {!row && <UnreadCount count={unread} className="absolute -right-3 -top-2" />}
        </span>
        <span className="max-w-full truncate">{t('navMenu')}</span>
        {row && <UnreadCount count={unread} className="ml-auto" />}
        {unread > 0 && <span className="sr-only">{unread} {t('navUnread')}</span>}
      </button>
    </nav>
  )

  if (phone) {
    return <div className="on-sidebar shrink-0 border-t border-sidebar-border bg-sidebar p-1">{nav}</div>
  }

  return (
    <header
      className={cn(
        'on-sidebar flex shrink-0 flex-col gap-2 overflow-y-auto overflow-x-hidden border-r border-sidebar-border bg-sidebar py-2',
        'short:sticky short:top-0 short:h-dvh',
        open ? 'w-52 px-2' : 'w-[84px] px-1.5',
      )}
    >
      <div className={cn('flex items-center gap-1', open ? 'justify-between' : 'flex-col')}>
        <BrandLink compact={!open} />
        <button
          type="button"
          onClick={onToggle}
          aria-label={open ? t('ariaCollapseSidebar') : t('ariaExpandSidebar')}
          aria-expanded={open}
          className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-sidebar-muted transition-colors hover:bg-sidebar-active hover:text-sidebar-foreground pointer-coarse:h-11 pointer-coarse:w-11"
        >
          <PanelLeft size={18} aria-hidden="true" />
        </button>
      </div>
      {nav}
      <div className="mt-auto pt-4">
        <AccountMenu variant={open ? 'open' : 'folded'} />
      </div>
    </header>
  )
}
