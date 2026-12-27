import { useState, useEffect, useCallback } from 'react'
import { Loader2 } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { ApiError } from '@/api/client'
import {
  getAdminIdentityProxyConfig,
  patchAdminIdentityProxyConfig,
  testAdminIdentityProxyConfig,
} from '@/api/admin-identity-proxy'
import Loading from '@/components/common/Loading'
import Notice from '@/components/common/Notice'
import ServerError from '@/components/common/ServerError'
import { useI18n } from '@/i18n'
import AdminIdentityProxyInfoBlock from './AdminIdentityProxyInfoBlock'
import type { AdminIdentityProxyConfig } from './admin.types'
import { FIELD } from '@/components/ui/field'

const INPUT = FIELD
const CHECK = 'h-4 w-4 shrink-0 rounded border-input accent-primary disabled:opacity-50'
const CHECK_LABEL = 'text-sm text-foreground pointer-coarse:flex pointer-coarse:min-h-11 pointer-coarse:flex-1 pointer-coarse:items-center'
const LABEL = 'mb-1.5 block text-xs font-medium text-foreground'

function applyConfig(
  data: AdminIdentityProxyConfig,
  set: {
    setEnabled: (v: boolean) => void
    setLabel: (v: string) => void
    setAutoLogin: (v: boolean) => void
    setAutoCreateUsers: (v: boolean) => void
    setAllowedDomains: (v: string) => void
    setTeamDomain: (v: string) => void
    setAudience: (v: string) => void
  },
) {
  set.setEnabled(data.enabled ?? false)
  set.setLabel(data.label ?? '')
  set.setAutoLogin(data.auto_login ?? false)
  set.setAutoCreateUsers(data.auto_create_users ?? false)
  set.setAllowedDomains((data.allowed_domains ?? []).join(', '))
  const cfg = (data.config ?? {}) as Record<string, string>
  set.setTeamDomain(cfg.team_domain ?? '')
  set.setAudience(cfg.audience ?? '')
}

export default function AdminIdentityProxy() {
  const { t } = useI18n()

  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)

  const [enabled, setEnabled] = useState(false)
  const [label, setLabel] = useState('')
  const [autoLogin, setAutoLogin] = useState(false)
  const [autoCreateUsers, setAutoCreateUsers] = useState(false)
  const [allowedDomains, setAllowedDomains] = useState('')
  const [teamDomain, setTeamDomain] = useState('')
  const [audience, setAudience] = useState('')

  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState<{ conflict: boolean; raw: string } | null>(null)
  const [saved, setSaved] = useState(false)

  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState<{ ok: boolean; error?: string } | null>(null)

  const setters = { setEnabled, setLabel, setAutoLogin, setAutoCreateUsers, setAllowedDomains, setTeamDomain, setAudience }

  const load = useCallback(async () => {
    setLoading(true)
    setLoadError(null)
    try {
      applyConfig(await getAdminIdentityProxyConfig(), setters)
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => { load() }, [load])

  async function handleSave() {
    setSaving(true)
    setSaveError(null)
    setSaved(false)
    setTestResult(null)
    try {
      const domains = allowedDomains.split(',').map(d => d.trim()).filter(Boolean)
      const data = await patchAdminIdentityProxyConfig({
        provider_type: 'cloudflare_access',
        enabled,
        label,
        auto_login: autoLogin,
        auto_create_users: autoCreateUsers,
        allowed_domains: domains,
        config: { team_domain: teamDomain.trim(), audience: audience.trim() },
      })
      applyConfig(data, setters)
      setSaved(true)
      setTimeout(() => setSaved(false), 3000)
    } catch (err) {
      const conflict = err instanceof ApiError && err.code === 'IDENTITY_PROXY_CONFLICT_OIDC_ACTIVE'
      setSaveError({ conflict, raw: err instanceof Error ? err.message : '' })
    } finally {
      setSaving(false)
    }
  }

  async function handleTest() {
    setTesting(true)
    setTestResult(null)
    try {
      setTestResult(await testAdminIdentityProxyConfig())
    } catch (err) {
      setTestResult({ ok: false, error: err instanceof Error ? err.message : '' })
    } finally {
      setTesting(false)
    }
  }

  const busy = saving || testing

  if (loading) {
    return (
      <SectionCard title={t('adminIpTitle')} description={t('adminIpDesc')}>
        <Loading label={t('loading')} />
      </SectionCard>
    )
  }

  if (loadError !== null) {
    return (
      <SectionCard title={t('adminIpTitle')} description={t('adminIpDesc')}>
        <ServerError raw={loadError} fallback={t('adminIpLoadFailed')}>
          <Button variant="outline" size="sm" onClick={load}>{t('retry')}</Button>
        </ServerError>
      </SectionCard>
    )
  }

  return (
    <SectionCard title={t('adminIpTitle')} description={t('adminIpDesc')}>
      <div className="flex flex-col gap-5">
        <div className="flex items-center gap-3">
          <input id="ip-enabled" type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} disabled={busy} className={CHECK} />
          <label htmlFor="ip-enabled" className={CHECK_LABEL}>{t('labelEnabled')}</label>
        </div>

        <div>
          <label htmlFor="ip-label" className={LABEL}>{t('adminIpLabel')}</label>
          <input id="ip-label" type="text" value={label} onChange={e => setLabel(e.target.value)} className={INPUT} disabled={busy} placeholder={t('adminIpLabelExample')} />
        </div>

        <div>
          <label htmlFor="ip-team-domain" className={LABEL}>{t('adminIpTeamDomain')}</label>
          <input id="ip-team-domain" type="text" value={teamDomain} onChange={e => setTeamDomain(e.target.value)} className={INPUT} disabled={busy} placeholder="yourteam.cloudflareaccess.com" />
        </div>

        <div>
          <label htmlFor="ip-audience" className={LABEL}>{t('adminIpAudience')}</label>
          <input id="ip-audience" type="text" value={audience} onChange={e => setAudience(e.target.value)} className={INPUT} disabled={busy} />
        </div>

        <div>
          <label htmlFor="ip-domains" className={LABEL}>{t('adminIpAllowedDomains')}</label>
          <input id="ip-domains" type="text" value={allowedDomains} onChange={e => setAllowedDomains(e.target.value)} className={INPUT} disabled={busy} placeholder="example.com, acme.org" />
          <p className="mt-1 text-xs text-muted-foreground">{t('adminIpAllowedDomainsHint')}</p>
        </div>

        <div className="flex items-center gap-3">
          <input id="ip-auto-login" type="checkbox" checked={autoLogin} onChange={e => setAutoLogin(e.target.checked)} disabled={busy} className={CHECK} />
          <label htmlFor="ip-auto-login" className={CHECK_LABEL}>{t('adminIpAutoLogin')}</label>
        </div>

        <div className="flex items-center gap-3">
          <input id="ip-auto-create" type="checkbox" checked={autoCreateUsers} onChange={e => setAutoCreateUsers(e.target.checked)} disabled={busy} className={CHECK} />
          <label htmlFor="ip-auto-create" className={CHECK_LABEL}>{t('adminIpAutoCreateUsers')}</label>
        </div>

        {saveError && (saveError.conflict
          ? <Notice tone="error" text={t('adminIdentityProxyOidcConflict')} />
          : <ServerError raw={saveError.raw} fallback={t('saveFailed')} />)}

        {saved && <Notice tone="success" text={t('adminSettingsSaved')} />}

        {testResult && (testResult.ok
          ? <Notice tone="success" text={t('adminIpTestOk')} />
          : <ServerError raw={testResult.error ?? ''} fallback={t('testFailed')} />)}

        <AdminIdentityProxyInfoBlock />

        <div className="flex flex-wrap gap-2">
          <Button size="sm" onClick={handleSave} disabled={busy}>
            {saving && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
            {t('saveChanges')}
          </Button>
          <Button size="sm" variant="outline" onClick={handleTest} disabled={busy}>
            {testing && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
            {t('testConnection')}
          </Button>
        </div>
      </div>
    </SectionCard>
  )
}
