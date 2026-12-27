import { useState, useEffect } from 'react'
import { Info } from 'lucide-react'
import { getGeneralSettings } from '@/api/admin-settings'
import { useI18n } from '@/i18n'
import CopyValue from './CopyValue'

const CF_HEADER = 'Cf-Access-Jwt-Assertion'

export default function AdminIdentityProxyInfoBlock() {
  const { t } = useI18n()
  const [effectiveUrl, setEffectiveUrl] = useState<string | null>(null)

  useEffect(() => {
    getGeneralSettings()
      .then(s => setEffectiveUrl(s.effective_public_base_url || s.public_base_url || null))
      .catch(() => undefined)
  }, [])

  const publicBaseUrl = (effectiveUrl || '').replace(/\/+$/, '')

  return (
    <div className="rounded-lg border border-border bg-muted/40 p-3.5">
      <div className="mb-2.5 flex items-center gap-1.5">
        <Info size={12} className="shrink-0 text-muted-foreground" aria-hidden="true" />
        <p className="text-xs font-semibold text-foreground">{t('adminIpInfoTitle')}</p>
      </div>

      <p className="mb-3 text-xs text-muted-foreground">{t('adminIpInfoDesc')}</p>

      <div className="flex flex-col gap-2">
        {publicBaseUrl && <CopyValue label={t('adminIpInfoPublicUrl')} value={publicBaseUrl} />}
        {publicBaseUrl && <CopyValue label={t('adminIpInfoAppUrl')} value={publicBaseUrl} />}

        <div>
          <p className="text-xs font-medium text-muted-foreground">{t('adminIpInfoCallback')}</p>
          <p className="text-xs italic text-muted-foreground">{t('adminIpInfoCallbackNA')}</p>
        </div>

        <CopyValue label={t('adminIpInfoHeader')} value={CF_HEADER} />

        <div>
          <p className="text-xs font-medium text-muted-foreground">{t('adminIpInfoCfFields')}</p>
          <ul className="mt-0.5 list-disc pl-4 text-xs text-muted-foreground">
            <li>{t('adminIpTeamDomain')}</li>
            <li>{t('adminIpAudience')}</li>
          </ul>
        </div>
      </div>
    </div>
  )
}
