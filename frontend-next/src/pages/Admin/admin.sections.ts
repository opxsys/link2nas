// The sections of the administration, by family.
import {
  AlertTriangle, Bell, Cpu, KeyRound, LayoutDashboard, Mail, Megaphone, Search, Settings2, ShieldAlert, ShieldCheck,
  Timer, Trash2, Users, Wrench,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { TranslationKey } from '@/i18n'
import type { AdminSection } from './admin.types'

interface Section {
  id: AdminSection
  labelKey: TranslationKey
  icon: LucideIcon
  /** Has nothing to manage when there is only one user. */
  multiUser?: true
}

interface Family {
  labelKey?: TranslationKey
  sections: Section[]
}

export const FAMILIES: Family[] = [
  { sections: [{ id: 'overview', labelKey: 'adminNavOverview', icon: LayoutDashboard }] },
  { labelKey: 'adminGroupPeople', sections: [
    { id: 'users', labelKey: 'adminNavUsers', icon: Users, multiUser: true },
    { id: 'announcements', labelKey: 'adminNavAnnouncements', icon: Megaphone, multiUser: true },
  ] },
  { labelKey: 'adminGroupAccess', sections: [
    { id: 'security', labelKey: 'adminNavSecurity', icon: ShieldCheck },
    { id: 'sso', labelKey: 'adminNavSso', icon: KeyRound, multiUser: true },
    { id: 'identity-proxy', labelKey: 'adminNavIdentityProxy', icon: ShieldAlert, multiUser: true },
    { id: 'timeouts', labelKey: 'adminNavTimeouts', icon: Timer },
  ] },
  { labelKey: 'adminGroupServices', sections: [
    { id: 'emails', labelKey: 'adminNavEmails', icon: Mail },
    { id: 'notifications', labelKey: 'adminNavNotifications', icon: Bell },
    { id: 'prowlarr', labelKey: 'adminNavProwlarr', icon: Search },
    { id: 'runtime', labelKey: 'adminNavRuntime', icon: Cpu },
  ] },
  { labelKey: 'adminGroupInstance', sections: [
    { id: 'general', labelKey: 'adminNavGeneral', icon: Settings2 },
    { id: 'cleanup', labelKey: 'adminNavCleanup', icon: Trash2 },
    { id: 'system-events', labelKey: 'adminNavEvents', icon: AlertTriangle },
    { id: 'maintenance', labelKey: 'adminNavMaintenance', icon: Wrench },
  ] },
]

const ALL = FAMILIES.flatMap((family) => family.sections)

/** The address of a section; it is the one beta.10 already read. */
export const adminPath = (id: AdminSection) => `/admin?section=${id}`

/** An absent, unknown or hidden section opens the overview. */
export function resolveAdminSection(param: string | null, singleUserMode: boolean): AdminSection {
  const found = ALL.find((section) => section.id === param)
  return found && !(singleUserMode && found.multiUser) ? found.id : 'overview'
}
