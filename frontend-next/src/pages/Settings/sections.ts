import { User, Cloud, FolderOutput, Key, Bell, Search, Eye, HardDrive, Magnet } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { TranslationKey } from '@/i18n'
import type { SettingsSection } from './settings.types'

interface Section {
  id: SettingsSection
  icon: LucideIcon
  labelKey: TranslationKey
}

/** In the order of a first set-up: where to download from, then where to send. */
export const SECTIONS: Section[] = [
  { id: 'providers',     icon: Cloud,        labelKey: 'navProviders' },
  { id: 'destinations',  icon: FolderOutput, labelKey: 'navDestinations' },
  { id: 'account',       icon: User,         labelKey: 'settingsNavAccount' },
  { id: 'accessibility', icon: Eye,          labelKey: 'settingsNavAccessibility' },
  { id: 'api-keys',      icon: Key,          labelKey: 'settingsNavApiKeys' },
  { id: 'notifications', icon: Bell,         labelKey: 'settingsNavNotifications' },
  { id: 'prowlarr',      icon: Search,       labelKey: 'navProwlarr' },
  { id: 'magnet',        icon: Magnet,       labelKey: 'settingsNavMagnet' },
  { id: 'space',         icon: HardDrive,    labelKey: 'settingsNavMySpace' },
]

/** The address of a section; it is the one beta.10 already used. */
export const sectionPath = (id: SettingsSection) => `/settings?section=${id}`

/** An absent or unknown section opens the account: a forced password change lands there. */
export function resolveSection(param: string | null): SettingsSection {
  return SECTIONS.some((section) => section.id === param) ? (param as SettingsSection) : 'account'
}
