import { NAV_ITEMS, type NavItem } from '@/lib/nav'
import { useMe } from '@/lib/useMe'
import { useProwlarrSearchAvailable } from '@/lib/useProwlarrSearchAvailable'

/** Menu entries this account may see: role, single-user mode and integrations. */
export function useNavEntries(): { main: NavItem[]; more: NavItem[] } {
  const { me } = useMe()
  const { available: prowlarrAvailable } = useProwlarrSearchAvailable()
  const isSuperAdmin = me?.role === 'super_admin'
  const singleUserMode = me?.single_user_mode === true
  const announcementsEnabled = me?.announcements_enabled !== false

  const visible = NAV_ITEMS.filter((item) => {
    if (item.to === '/prowlarr' && !prowlarrAvailable) return false
    if (item.superAdminOnly && !isSuperAdmin) return false
    if (item.hideWhenAnnouncementsDisabled && !announcementsEnabled) return false
    if (item.hideInSingleUserMode && singleUserMode) return false
    return true
  })
  return { main: visible.filter((item) => item.primary), more: visible.filter((item) => !item.primary) }
}
