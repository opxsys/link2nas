import { useState, useEffect } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Loader2 } from 'lucide-react'
import PageHeader from '@/components/layout/PageHeader'
import { resolveSection } from './sections'
import SettingsNav from './SettingsNav'
import AccountSettings from './AccountSettings'
import ProviderSettings from './ProviderSettings'
import DestinationSettings from './DestinationSettings'
import ApiKeysSettings from './ApiKeysSettings'
import NotificationSettings from './NotificationSettings'
import ProwlarrSettings from './ProwlarrSettings'
import AccessibilitySettings from './AccessibilitySettings'
import UserSpaceSettings from './UserSpaceSettings'
import MagnetSettings from './MagnetSettings'
import { getMe } from '@/api/me'
import { useAppInfo } from '@/lib/useAppInfo'
import { useI18n } from '@/i18n'
import './settings.css'

export default function Settings() {
  const [searchParams] = useSearchParams()
  // null until the account says whether it has a local space.
  const [canUseSpace, setCanUseSpace] = useState<boolean | null>(null)
  const { appInfo } = useAppInfo()
  const appName = appInfo.app_name || 'Link2NAS'
  const { t } = useI18n()

  useEffect(() => {
    getMe().then(me => setCanUseSpace(me.can_use_local_space)).catch(() => setCanUseSpace(false))
  }, [])

  const asked = resolveSection(searchParams.get('section'))
  const section = asked === 'space' && canUseSpace === false ? 'account' : asked

  return (
    <>
      <PageHeader title={t('navSettings')} description={`${t('settingsDescPre')} ${appName} ${t('settingsDescPost')}`} />
      <div className="settings">
        <div className="settings-layout">
          <SettingsNav activeSection={section} showSpace={canUseSpace === true} />
          <div className="min-w-0 flex-1">
            {section === 'account' && <AccountSettings />}
            {section === 'providers' && <ProviderSettings />}
            {section === 'destinations' && <DestinationSettings />}
            {section === 'api-keys' && <ApiKeysSettings />}
            {section === 'notifications' && <NotificationSettings />}
            {section === 'prowlarr' && <ProwlarrSettings />}
            {section === 'accessibility' && <AccessibilitySettings />}
            {section === 'magnet' && <MagnetSettings />}
            {section === 'space' && (canUseSpace
              ? <UserSpaceSettings />
              : <p className="flex items-center gap-2 text-sm text-muted-foreground"><Loader2 size={16} className="animate-spin" aria-hidden="true" />{t('loading')}</p>)}
          </div>
        </div>
      </div>
    </>
  )
}
