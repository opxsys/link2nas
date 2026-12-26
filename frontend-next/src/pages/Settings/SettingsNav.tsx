import { Link, useNavigate } from 'react-router-dom'
import { cn } from '@/lib/utils'
import { useI18n } from '@/i18n'
import { FIELD } from '@/components/ui/field'
import { SECTIONS, sectionPath } from './sections'
import type { SettingsSection } from './settings.types'

interface SettingsNavProps {
  activeSection: SettingsSection
  showSpace?: boolean
}

/** A list beside the section when there is room, a selector above it otherwise. */
export default function SettingsNav({ activeSection, showSpace }: SettingsNavProps) {
  const { t } = useI18n()
  const navigate = useNavigate()
  const visible = SECTIONS.filter((section) => section.id !== 'space' || showSpace)

  return (
    <>
      <div className="settings-select">
        <label htmlFor="settings-section" className="mb-1.5 block text-xs font-medium text-foreground">
          {t('settingsSection')}
        </label>
        <select
          id="settings-section"
          className={FIELD}
          value={activeSection}
          onChange={(event) => navigate(sectionPath(event.target.value as SettingsSection))}
        >
          {visible.map(({ id, labelKey }) => <option key={id} value={id}>{t(labelKey)}</option>)}
        </select>
      </div>

      <nav aria-label={t('ariaSettingsNav')} className="settings-list rounded-lg border border-border bg-card">
        <ul className="py-1">
          {visible.map(({ id, icon: Icon, labelKey }) => {
            const active = activeSection === id
            return (
              <li key={id}>
                <Link
                  to={sectionPath(id)}
                  aria-current={active ? 'page' : undefined}
                  className={cn(
                    'flex w-full items-center gap-3 border-l-2 px-4 py-2.5 text-sm transition-colors pointer-coarse:min-h-11',
                    'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring',
                    active
                      ? 'border-primary bg-primary-soft font-semibold text-primary'
                      : 'border-transparent text-muted-foreground hover:bg-accent hover:text-foreground',
                  )}
                >
                  <Icon size={15} aria-hidden="true" className="shrink-0" />
                  {t(labelKey)}
                </Link>
              </li>
            )
          })}
        </ul>
      </nav>
    </>
  )
}
