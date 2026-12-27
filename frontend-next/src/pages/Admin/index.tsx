import { useState, useEffect, type ComponentType } from 'react'
import { useSearchParams, useNavigate } from 'react-router-dom'
import { ShieldOff } from 'lucide-react'
import PageHeader from '@/components/layout/PageHeader'
import { Button } from '@/components/ui/button'
import { getMe } from '@/api/me'
import { useI18n } from '@/i18n'
import SectionNav from '@/components/layout/SectionNav'
import Loading from '@/components/common/Loading'
import { adminPath, FAMILIES, resolveAdminSection } from './admin.sections'
import AdminOverview from './AdminOverview'
import AdminUsers from './AdminUsers'
import AdminAnnouncements from './AdminAnnouncements'
import AdminEmails from './AdminEmails'
import AdminSecurity from './AdminSecurity'
import AdminRuntime from './AdminRuntime'
import AdminCleanup from './AdminCleanup'
import AdminSystemEvents from './AdminSystemEvents'
import AdminMaintenance from './AdminMaintenance'
import AdminGeneral from './AdminGeneral'
import AdminTimeouts from './AdminTimeouts'
import AdminSso from './AdminSso'
import AdminIdentityProxy from './AdminIdentityProxy'
import AdminProwlarr from './AdminProwlarr'
import AdminNotifications from './AdminNotifications'
import type { AdminSection } from './admin.types'

const PAGES: Record<Exclude<AdminSection, 'overview' | 'announcements'>, ComponentType> = {
  users: AdminUsers,
  emails: AdminEmails,
  security: AdminSecurity,
  runtime: AdminRuntime,
  notifications: AdminNotifications,
  cleanup: AdminCleanup,
  'system-events': AdminSystemEvents,
  maintenance: AdminMaintenance,
  general: AdminGeneral,
  timeouts: AdminTimeouts,
  sso: AdminSso,
  'identity-proxy': AdminIdentityProxy,
  prowlarr: AdminProwlarr,
}

type AuthState = 'loading' | 'allowed' | 'denied'

export default function Admin() {
  const { t } = useI18n()
  const [searchParams] = useSearchParams()
  const navigate = useNavigate()

  const [authState, setAuthState] = useState<AuthState>('loading')
  const [singleUserMode, setSingleUserMode] = useState(false)

  useEffect(() => {
    getMe()
      .then((me) => {
        setAuthState(me.role === 'super_admin' ? 'allowed' : 'denied')
        setSingleUserMode(Boolean(me.single_user_mode))
      })
      .catch(() => setAuthState('denied'))
  }, [])

  if (authState === 'loading') return <Loading label={t('adminVerifyingAccess')} />

  if (authState === 'denied') {
    return (
      <div className="flex flex-col items-center gap-4 py-20 text-center">
        <ShieldOff size={36} className="text-muted-foreground" aria-hidden="true" />
        <div>
          <p className="text-base font-medium text-foreground">{t('adminAccessDenied')}</p>
          <p className="mt-1 text-sm text-muted-foreground">{t('adminAccessDeniedDesc')}</p>
        </div>
        <Button variant="outline" size="sm" onClick={() => navigate(singleUserMode ? '/dashboard' : '/announcements')}>
          {singleUserMode ? t('navDashboard') : t('adminBackToAnnouncements')}
        </Button>
      </div>
    )
  }

  const section = resolveAdminSection(searchParams.get('section'), singleUserMode)
  const Page = section === 'overview' || section === 'announcements' ? null : PAGES[section]

  return (
    <>
      <PageHeader title={t('navAdmin')} description={t('adminDesc')} />
      <SectionNav
        active={section}
        selectLabel={t('adminSection')}
        navLabel={t('ariaAdminSections')}
        groups={FAMILIES
          .map((family) => ({
            label: family.labelKey && t(family.labelKey),
            items: family.sections
              .filter((item) => !(singleUserMode && item.multiUser))
              .map((item) => ({ id: item.id, icon: item.icon, label: t(item.labelKey), to: adminPath(item.id) })),
          }))
          .filter((family) => family.items.length > 0)}
      >
        {section === 'overview' && <AdminOverview singleUserMode={singleUserMode} />}
        {section === 'announcements' && <AdminAnnouncements openCreate={searchParams.get('action') === 'create'} />}
        {Page && <Page />}
      </SectionNav>
    </>
  )
}
