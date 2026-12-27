import type { LucideIcon } from 'lucide-react'
import {
  LayoutDashboard,
  List,
  Megaphone,
  Search,
  Bell,
  Settings,
  ShieldCheck,
  Wrench,
} from 'lucide-react'
import type { TranslationKey } from '@/i18n'

export interface NavItem {
  to: string
  i18nKey: TranslationKey
  icon: LucideIcon
  /** Shown in the menu itself; the others are listed behind its "Menu" button. */
  primary?: boolean
  /** If true, only shown to super_admin users. */
  superAdminOnly?: boolean
  /** If true, hidden when announcements are globally disabled. */
  hideWhenAnnouncementsDisabled?: boolean
  /** If true, hidden when the instance is running in single-user mode. */
  hideInSingleUserMode?: boolean
}

export const NAV_ITEMS: NavItem[] = [
  { to: '/dashboard',     i18nKey: 'navDashboard',     icon: LayoutDashboard, primary: true },
  { to: '/jobs',          i18nKey: 'navJobs',          icon: List,            primary: true },
  { to: '/settings',      i18nKey: 'navSettings',      icon: Settings,        primary: true },
  { to: '/prowlarr',      i18nKey: 'navProwlarr',      icon: Search },
  { to: '/announcements', i18nKey: 'navAnnouncements', icon: Megaphone, hideWhenAnnouncementsDisabled: true, hideInSingleUserMode: true },
  { to: '/notifications', i18nKey: 'navNotifications', icon: Bell },
  { to: '/admin',         i18nKey: 'navAdmin',         icon: ShieldCheck, superAdminOnly: true },
  { to: '/maintenance',   i18nKey: 'navMaintenance',   icon: Wrench,      superAdminOnly: true },
]

/** Pages with their own title that no menu entry points to. */
const NON_NAV_KEYS: Record<string, TranslationKey> = {
  '/jobs/new': 'navNewJob',
}

/** Title of the browser tab for a path of the signed-in app. */
export function getPageTitle(
  pathname: string,
  t: (key: TranslationKey) => string,
  appName = 'Link2NAS',
): string {
  // The router ignores case and a trailing slash.
  const path = pathname.toLowerCase().replace(/\/+$/, '') || '/'
  const item = NAV_ITEMS.find((entry) => entry.to === path)
  if (item) return t(item.i18nKey)
  if (NON_NAV_KEYS[path]) return t(NON_NAV_KEYS[path])
  return path === '/' || path === '/magnet' ? appName : t('notFoundTitle')
}
