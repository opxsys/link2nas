import { useState, useEffect } from 'react'
import { Info } from 'lucide-react'
import { getGeneralSettings } from '@/api/admin-settings'
import { useI18n } from '@/i18n'
import CopyValue from './CopyValue'

interface Props {
  slug: string
  issuer: string
  clientId: string
  scopes: string
}

export default function AdminSsoInfoBlock({ slug, issuer, clientId, scopes }: Props) {
  const { t } = useI18n()
  const [effectiveUrl, setEffectiveUrl] = useState<string | null>(null)

  useEffect(() => {
    getGeneralSettings()
      .then(s => setEffectiveUrl(s.effective_public_base_url || s.public_base_url || null))
      .catch(() => undefined)
  }, [])

  const slugTrimmed = slug.trim()
  const publicBaseUrl = (effectiveUrl || '').replace(/\/+$/, '')
  const callbackUrl = slugTrimmed && publicBaseUrl
    ? `${publicBaseUrl}/api/v2/auth/oidc/${slugTrimmed}/callback`
    : null

  const displayScopes = scopes.trim() || 'openid email profile'

  return (
    <div className="rounded-lg border border-border bg-muted/40 p-3.5">
      <div className="mb-2.5 flex items-center gap-1.5">
        <Info size={12} className="shrink-0 text-muted-foreground" aria-hidden="true" />
        <p className="text-xs font-semibold text-foreground">{t('adminSsoInfoTitle')}</p>
      </div>

      <div className="flex flex-col gap-2">
        {effectiveUrl && <CopyValue label={t('adminSsoInfoEffectiveUrl')} value={publicBaseUrl} />}
        {callbackUrl ? (
          <CopyValue label={t('adminSsoInfoCallbackUrl')} value={callbackUrl} />
        ) : (
          <div>
            <p className="text-xs font-medium text-muted-foreground">{t('adminSsoInfoCallbackUrl')}</p>
            <p className="text-xs italic text-muted-foreground">{t('adminSsoInfoSlugEmpty')}</p>
          </div>
        )}
        <CopyValue label={t('adminSsoInfoRecommendedScopes')} value={displayScopes} />
        {issuer.trim() && <CopyValue label={t('adminSsoIssuer')} value={issuer.trim()} />}
        {clientId.trim() && <CopyValue label={t('adminSsoClientId')} value={clientId.trim()} />}

        <p className="text-xs text-muted-foreground">{t('adminSsoInfoCallbackHint')}</p>
        <p className="text-xs text-muted-foreground">{t('adminSsoInfoKeycloakHint')}</p>
      </div>
    </div>
  )
}
