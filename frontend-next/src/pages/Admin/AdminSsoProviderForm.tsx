import { useState, useId } from 'react'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { ApiError } from '@/api/client'
import { createAdminOidcProvider, updateAdminOidcProvider } from '@/api/admin-oidc-providers'
import Notice from '@/components/common/Notice'
import ServerError from '@/components/common/ServerError'
import { useI18n } from '@/i18n'
import AdminSsoInfoBlock from './AdminSsoInfoBlock'
import type { AdminOidcProvider, OidcProviderPayload } from './admin.types'
import Modal from '@/components/common/Modal'
import { FIELD } from '@/components/ui/field'

const LABEL = 'mb-1 block text-xs font-medium text-foreground'
const INPUT = FIELD
const HINT = 'mt-1 text-xs text-muted-foreground'

interface Props {
  provider: AdminOidcProvider | null
  onSaved: (p: AdminOidcProvider) => void
  onClose: () => void
}

function domainsToString(arr: string[]): string { return arr.join(', ') }
function stringToDomains(s: string): string[] {
  return s.split(',').map(d => d.trim().toLowerCase()).filter(Boolean)
}

export default function AdminSsoProviderForm({ provider, onSaved, onClose }: Props) {
  const { t } = useI18n()
  const id = useId()
  const isEdit = provider !== null

  const [name, setName]       = useState(provider?.name ?? '')
  const [slug, setSlug]       = useState(provider?.slug ?? '')
  const [issuer, setIssuer]   = useState(provider?.issuer ?? '')
  const [clientId, setClientId] = useState(provider?.client_id ?? '')
  const [secret, setSecret]   = useState('')
  const [scopes, setScopes]   = useState(provider?.scopes ?? 'openid email profile')
  const [buttonLabel, setButtonLabel] = useState(provider?.button_label ?? '')
  const [autoCreate, setAutoCreate]   = useState(provider?.auto_create_users ?? false)
  const [domains, setDomains] = useState(isEdit ? domainsToString(provider.allowed_domains) : '')
  const [stateTtl, setStateTtl]     = useState(provider?.state_ttl_seconds ?? 600)
  const [exchangeTtl, setExchangeTtl] = useState(provider?.exchange_code_ttl_seconds ?? 60)
  const [sortOrder, setSortOrder]   = useState(provider?.sort_order ?? 0)
  const [enabled, setEnabled] = useState(provider?.enabled ?? true)

  const [saving, setSaving] = useState(false)
  const [error, setError]   = useState<{ conflict: boolean; raw: string } | null>(null)

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    setSaving(true)
    try {
      const payload: Partial<OidcProviderPayload> = {
        name: name.trim(),
        enabled,
        issuer: issuer.trim(),
        client_id: clientId.trim(),
        scopes: scopes.trim(),
        button_label: buttonLabel.trim(),
        auto_create_users: autoCreate,
        allowed_domains: stringToDomains(domains),
        state_ttl_seconds: stateTtl,
        exchange_code_ttl_seconds: exchangeTtl,
        sort_order: sortOrder,
      }
      if (!isEdit) {
        payload.slug = slug.trim()
      }
      if (secret.trim()) {
        payload.client_secret = secret.trim()
      }

      const saved = isEdit
        ? await updateAdminOidcProvider(provider.id, payload)
        : await createAdminOidcProvider(payload as OidcProviderPayload)

      onSaved(saved)
    } catch (err) {
      const conflict = err instanceof ApiError && err.code === 'OIDC_PROVIDER_CONFLICT_IDENTITY_PROXY_ACTIVE'
      setError({ conflict, raw: err instanceof Error ? err.message : '' })
    } finally {
      setSaving(false)
    }
  }

  return (
    <Modal
      title={isEdit ? t('adminSsoEditTitle') : t('adminSsoCreateTitle')}
      onClose={onClose}
      size="lg"
    >
      <form onSubmit={handleSubmit} className="flex flex-col gap-4 p-5">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor={`${id}-1`} className={LABEL}>{t('adminSsoProviderName')}</label>
            <input id={`${id}-1`} className={INPUT} value={name} onChange={e => setName(e.target.value)} disabled={saving} required />
          </div>
          <div>
            <label htmlFor={`${id}-2`} className={LABEL}>{t('adminSsoSlug')}</label>
            <input id={`${id}-2`}
              className={INPUT}
              value={slug}
              onChange={e => setSlug(e.target.value)}
              disabled={saving || isEdit}
              placeholder={isEdit ? provider.slug : 'keycloak'}
              required={!isEdit}
            />
            {!isEdit && <p className={HINT}>{t('adminSsoSlugHint')}</p>}
          </div>
        </div>

        <div>
          <label htmlFor={`${id}-3`} className={LABEL}>{t('adminSsoIssuer')}</label>
          <input id={`${id}-3`} className={INPUT} value={issuer} onChange={e => setIssuer(e.target.value)} disabled={saving} placeholder="https://idp.example.com/realm/myrealm" required />
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor={`${id}-4`} className={LABEL}>{t('adminSsoClientId')}</label>
            <input id={`${id}-4`} className={INPUT} value={clientId} onChange={e => setClientId(e.target.value)} disabled={saving} required />
          </div>
          <div>
            <label htmlFor={`${id}-5`} className={LABEL}>{t('adminSsoClientSecret')}</label>
            <input id={`${id}-5`}
              className={INPUT}
              type="password"
              autoComplete="new-password"
              value={secret}
              onChange={e => setSecret(e.target.value)}
              disabled={saving}
              placeholder={isEdit && provider.has_client_secret ? t('adminSsoSecretConfigured') : ''}
            />
            {!isEdit && <p className={HINT}>{t('adminSsoSecretHint')}</p>}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor={`${id}-6`} className={LABEL}>{t('adminSsoScopes')}</label>
            <input id={`${id}-6`} className={INPUT} value={scopes} onChange={e => setScopes(e.target.value)} disabled={saving} />
          </div>
          <div>
            <label htmlFor={`${id}-7`} className={LABEL}>{t('adminSsoButtonLabel')}</label>
            <input id={`${id}-7`} className={INPUT} value={buttonLabel} onChange={e => setButtonLabel(e.target.value)} disabled={saving} placeholder={t('adminSsoButtonExample')} />
          </div>
        </div>

        <div>
          <label htmlFor={`${id}-8`} className={LABEL}>{t('adminSsoAllowedDomains')}</label>
          <input id={`${id}-8`} className={INPUT} value={domains} onChange={e => setDomains(e.target.value)} disabled={saving} placeholder="example.com, corp.example.com" />
          <p className={HINT}>{t('adminSsoAllowedDomainsHint')}</p>
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div>
            <label htmlFor={`${id}-9`} className={LABEL}>{t('adminSsoStateTtl')}</label>
            <input id={`${id}-9`} className={INPUT} type="number" min={30} value={stateTtl} onChange={e => setStateTtl(Number(e.target.value))} disabled={saving} />
          </div>
          <div>
            <label htmlFor={`${id}-10`} className={LABEL}>{t('adminSsoExchangeTtl')}</label>
            <input id={`${id}-10`} className={INPUT} type="number" min={10} value={exchangeTtl} onChange={e => setExchangeTtl(Number(e.target.value))} disabled={saving} />
          </div>
          <div>
            <label htmlFor={`${id}-11`} className={LABEL}>{t('adminSsoSortOrder')}</label>
            <input id={`${id}-11`} className={INPUT} type="number" value={sortOrder} onChange={e => setSortOrder(Number(e.target.value))} disabled={saving} />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
          <label className="flex cursor-pointer items-center gap-2 text-sm text-foreground pointer-coarse:min-h-11">
            <input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} disabled={saving} className="h-4 w-4 rounded border-input" />
            {t('adminSsoEnabled')}
          </label>
          <label className="flex cursor-pointer items-center gap-2 text-sm text-foreground pointer-coarse:min-h-11">
            <input type="checkbox" checked={autoCreate} onChange={e => setAutoCreate(e.target.checked)} disabled={saving} className="h-4 w-4 rounded border-input" />
            {t('adminSsoAutoCreateUsers')}
          </label>
        </div>

        <AdminSsoInfoBlock slug={slug} issuer={issuer} clientId={clientId} scopes={scopes} />

        {error && (error.conflict
          ? <Notice tone="error" text={t('adminSsoIdentityProxyConflict')} />
          : <ServerError raw={error.raw} fallback={t('adminSsoSaveFailed')} />)}

        <div className="flex justify-end gap-2 border-t border-border pt-4">
          <Button type="button" variant="outline" size="sm" onClick={onClose} disabled={saving}>
            {t('adminSsoCancel')}
          </Button>
          <Button type="submit" size="sm" disabled={saving}>
            {saving && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
            {t('adminSsoSave')}
          </Button>
        </div>
      </form>
    </Modal>
  )
}
