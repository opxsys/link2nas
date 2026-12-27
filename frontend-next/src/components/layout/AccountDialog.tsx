import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { LogOut, User, Monitor, Sun, Moon, SunMoon, Eye } from 'lucide-react'
import Modal from '@/components/common/Modal'
import { Button } from '@/components/ui/button'
import { type ThemePreference, THEME_PREFERENCES } from '@/lib/themes'
import { useTheme } from '@/lib/useTheme'
import { updateMe } from '@/api/me'
import { logout } from '@/api/auth'
import { useMe, invalidateMe } from '@/lib/useMe'
import { useI18n, type TranslationKey } from '@/i18n'

const THEMES: Record<ThemePreference, { icon: typeof Sun; key: TranslationKey }> = {
  auto:            { icon: Monitor, key: 'themeAuto' },
  light:           { icon: Sun,     key: 'themeLight' },
  dark:            { icon: Moon,    key: 'themeDark' },
  'high-contrast': { icon: SunMoon, key: 'themeHighContrast' },
  colorblind:      { icon: Eye,     key: 'themeColorblind' },
}

const LANGUAGES: { value: string; labelKey: TranslationKey }[] = [
  { value: '',   labelKey: 'langSystem'  },
  { value: 'en', labelKey: 'langEnglish' },
  { value: 'fr', labelKey: 'langFrench'  },
]

interface Props {
  name: string
  roleLabel: string
  onClose: () => void
}

/** Account page, appearance, language and sign-out. */
export default function AccountDialog({ name, roleLabel, onClose }: Props) {
  const navigate = useNavigate()
  const { preference, setPreference } = useTheme()
  const { me } = useMe()
  const { t } = useI18n()
  const [lang, setLang] = useState(me?.preferred_language ?? '')

  async function handleLangChange(value: string) {
    setLang(value)
    try {
      await updateMe({ preferred_language: value || null })
      invalidateMe()
    } catch { /* the previous language stays on the next load */ }
  }

  async function handleLogout() {
    try {
      await logout()
    } catch {
      // always clear local state even if the backend call fails
    }
    localStorage.removeItem('link2nas_token')
    navigate('/login')
  }

  return (
    <Modal title={name} onClose={onClose} size="sm">
      <div className="flex flex-col gap-4 px-5 py-4">
        <p className="text-sm text-muted-foreground">{roleLabel}</p>
        <Button variant="outline" className="justify-start" onClick={() => { onClose(); navigate('/settings') }}>
          <User size={16} aria-hidden="true" />
          {t('myAccount')}
        </Button>

        <fieldset>
          <legend className="mb-2 text-sm font-semibold text-foreground">{t('appearance')}</legend>
          <div className="flex flex-wrap gap-1.5">
            {THEME_PREFERENCES.map(({ value }) => {
              const { icon: Icon, key } = THEMES[value]
              return (
                <Button key={value} size="sm" variant={preference === value ? 'selected' : 'outline'}
                  aria-pressed={preference === value} onClick={() => setPreference(value)}>
                  <Icon size={14} aria-hidden="true" />
                  {t(key)}
                </Button>
              )
            })}
          </div>
        </fieldset>

        <fieldset>
          <legend className="mb-2 text-sm font-semibold text-foreground">{t('language')}</legend>
          <div className="flex flex-wrap gap-1.5">
            {LANGUAGES.map(({ value, labelKey }) => (
              <Button key={value} size="sm" variant={lang === value ? 'selected' : 'outline'}
                aria-pressed={lang === value} onClick={() => handleLangChange(value)}>
                {t(labelKey)}
              </Button>
            ))}
          </div>
        </fieldset>

        {!me?.single_user_mode && (
          <Button variant="destructive" className="justify-start" onClick={handleLogout}>
            <LogOut size={16} aria-hidden="true" />
            {t('signOut')}
          </Button>
        )}
      </div>
    </Modal>
  )
}
