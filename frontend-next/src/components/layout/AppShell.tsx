import { useCallback, useState, useEffect } from 'react'
import { Outlet } from 'react-router-dom'
import Rail from './Rail'
import MobileHeader from './MobileHeader'
import MenuDialog from './MenuDialog'
import AnnouncementBanner from './AnnouncementBanner'
import { AnnouncementBadgeProvider } from '@/context/AnnouncementBadgeContext'
import { reloadThemePreference } from '@/lib/useTheme'
import { useDocumentTitle } from '@/lib/useDocumentTitle'
import { useRail } from '@/lib/useRail'
import { useI18n } from '@/i18n'
import { useDocumentLang } from '@/lib/useDocumentLang'

export default function AppShell() {
  const { phone, open, toggle } = useRail()
  const [menuOpen, setMenuOpen] = useState(false)
  const closeMenu = useCallback(() => setMenuOpen(false), [])
  const { t, lang } = useI18n()
  useDocumentLang(lang)
  useDocumentTitle()

  // Sync theme with backend once on mount; localStorage cache applies first (no flash)
  useEffect(() => { reloadThemePreference() }, [])

  const rail = <Rail phone={phone} open={open} onToggle={toggle} menuOpen={menuOpen} onOpenMenu={() => setMenuOpen(true)} />

  return (
    <AnnouncementBadgeProvider>
      {/* Only the content scrolls; on a very short screen the whole page does. */}
      <div className="flex h-screen h-dvh flex-col overflow-hidden bg-background short:h-auto short:min-h-dvh short:overflow-visible md:flex-row">
        <a
          href="#content"
          className="sr-only z-50 rounded-md border-border bg-card text-sm text-foreground focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:border focus:px-3 focus:py-2"
        >
          {t('skipToContent')}
        </a>
        {/* Elements stay in the order they are seen, for the keyboard. */}
        {phone ? <MobileHeader /> : rail}
        <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden short:overflow-visible">
          <AnnouncementBanner />
          {/* "relative" keeps screen-reader-only texts inside the scrolling area. */}
          <main id="content" tabIndex={-1} className="relative flex-1 overflow-y-auto p-4 outline-none short:overflow-visible">
            <div className="mx-auto w-full max-w-[1360px]">
              <Outlet />
            </div>
          </main>
        </div>
        {phone && rail}
        {menuOpen && <MenuDialog onClose={closeMenu} />}
      </div>
    </AnnouncementBadgeProvider>
  )
}
