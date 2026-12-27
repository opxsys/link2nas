import { useEffect, useRef, useState } from 'react'
import { Eye, Monitor, Moon, Settings2, Sun, SunMoon } from 'lucide-react'
import { THEME_PREFERENCES, type ThemePreference } from '@/lib/themes'
import { useTheme } from '@/lib/useTheme'
import { useAuthI18n, type TranslationKey } from '@/i18n'
import { cn } from '@/lib/utils'

const THEMES: Record<ThemePreference, { Icon: typeof Sun; labelKey: TranslationKey }> = {
  auto: { Icon: Monitor, labelKey: 'themeAuto' },
  light: { Icon: Sun, labelKey: 'themeLight' },
  dark: { Icon: Moon, labelKey: 'themeDark' },
  'high-contrast': { Icon: SunMoon, labelKey: 'themeHighContrast' },
  colorblind: { Icon: Eye, labelKey: 'themeColorblind' },
}

const choice = (active: boolean) => cn(
  'flex min-h-8 items-center gap-1.5 rounded px-2.5 text-xs font-medium focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring pointer-coarse:min-h-11',
  active ? 'bg-primary text-primary-foreground' : 'text-muted-foreground hover:bg-accent hover:text-foreground',
)

/** Theme and language, before anyone is signed in. */
export default function AuthSettings() {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  const button = useRef<HTMLButtonElement>(null)
  const { preference, setPreference } = useTheme()
  const { lang, setLang, t } = useAuthI18n()

  useEffect(() => {
    if (!open) return
    function onKey(e: KeyboardEvent) {
      if (e.key !== 'Escape') return
      setOpen(false)
      button.current?.focus()
    }
    function onPointer(e: MouseEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('keydown', onKey)
    document.addEventListener('mousedown', onPointer)
    return () => {
      document.removeEventListener('keydown', onKey)
      document.removeEventListener('mousedown', onPointer)
    }
  }, [open])

  return (
    <div ref={ref} className="relative">
      <button
        ref={button}
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        aria-controls="auth-settings"
        aria-label={t('ariaAuthSettings')}
        className="flex h-8 w-8 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring pointer-coarse:h-11 pointer-coarse:w-11"
      >
        <Settings2 size={16} aria-hidden="true" />
      </button>

      {open && (
        <div id="auth-settings" className="absolute right-0 top-full z-50 mt-1 flex w-64 flex-col gap-3 rounded-lg border border-border bg-card p-3 shadow-lg">
          <fieldset>
            <legend className="mb-1.5 text-xs font-semibold text-muted-foreground">{t('appearance')}</legend>
            <div className="flex flex-wrap gap-1">
              {THEME_PREFERENCES.map(({ value }) => {
                const { Icon, labelKey } = THEMES[value]
                return (
                  <button key={value} type="button" onClick={() => setPreference(value)}
                    aria-pressed={preference === value} className={choice(preference === value)}>
                    <Icon size={13} aria-hidden="true" />
                    {t(labelKey)}
                  </button>
                )
              })}
            </div>
          </fieldset>
          <fieldset className="border-t border-border pt-2">
            <legend className="sr-only">{t('language')}</legend>
            <p className="mb-1.5 text-xs font-semibold text-muted-foreground" aria-hidden="true">{t('language')}</p>
            <div className="flex gap-1">
              {(['fr', 'en'] as const).map((code) => (
                <button key={code} type="button" lang={code} onClick={() => setLang(code)}
                  aria-pressed={lang === code} className={choice(lang === code)}>
                  {code === 'fr' ? 'Français' : 'English'}
                </button>
              ))}
            </div>
          </fieldset>
        </div>
      )}
    </div>
  )
}
