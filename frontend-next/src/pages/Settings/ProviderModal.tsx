import { useState, useEffect } from 'react'
import { Loader2, KeyRound } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { saveProviderConfig } from '@/api/provider-configs'
import type { ProviderConfig } from '@/api/provider-configs'
import { useErrorText } from '@/lib/serverMessages/useErrorText'
import { useI18n } from '@/i18n'
import { PROVIDER_TYPES } from '@/lib/provider-types'
import Modal from '@/components/common/Modal'
import { FIELD } from '@/components/ui/field'

const INPUT = FIELD
const LABEL = 'mb-1.5 block text-xs font-medium text-foreground'
const SELECT = FIELD

interface Props {
  initial: ProviderConfig | null  // null = create, set = edit
  onClose: () => void
  onSaved: () => void
  /** No profile is the default yet: say what the box does. */
  noDefault?: boolean
}

export default function ProviderModal({ initial, onClose, onSaved, noDefault }: Props) {
  const { t } = useI18n()
  const errorText = useErrorText()
  const isEdit = initial !== null

  const [name,         setName]         = useState(initial?.name          ?? '')
  const [providerType, setProviderType] = useState(initial?.provider_type ?? 'realdebrid')
  const [apiKey,       setApiKey]       = useState('')
  const [isEnabled,    setIsEnabled]    = useState(initial?.is_enabled    ?? true)
  const [isDefault,    setIsDefault]    = useState(initial?.is_default    ?? false)
  const [saving,       setSaving]       = useState(false)
  const [error,        setError]        = useState<string | null>(null)

  useEffect(() => {
    setName(initial?.name          ?? '')
    setProviderType(initial?.provider_type ?? 'realdebrid')
    setApiKey('')
    setIsEnabled(initial?.is_enabled ?? true)
    setIsDefault(initial?.is_default ?? false)
    setError(null)
  }, [initial])

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!name.trim()) { setError(t('nameRequired')); return }
    if (!isEdit && !apiKey.trim()) { setError(t('provApiKeyRequired')); return }

    setSaving(true)
    setError(null)
    try {
      await saveProviderConfig({
        provider_config_id: initial?.id,
        provider_type: providerType,
        name: name.trim(),
        api_key: apiKey.trim() || undefined,
        is_enabled: isEnabled,
        is_default: isDefault,
        // A new key may belong to another account: its date is then unknown.
        account_expires_at: apiKey.trim() ? undefined : initial?.account_expires_at,
      })
      onSaved()
      onClose()
    } catch (err) {
      setError(errorText(err, t('providerSaveFailed')))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Modal
      title={isEdit ? `${t('editModalPre')} ${initial.name}` : t('addProvider')}
      onClose={onClose}
      size="md"
    >
      <form onSubmit={handleSubmit} className="flex flex-col gap-4 p-5">
        <div>
          <label htmlFor="prov-name" className={LABEL}>{t('colName')}</label>
          <input id="prov-name" type="text" value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t('phProviderName')} className={INPUT} />
        </div>

        <div>
          <label htmlFor="prov-type" className={LABEL}>{t('labelProviderType')}</label>
          <select id="prov-type" value={providerType}
            onChange={(e) => setProviderType(e.target.value)}
            disabled={isEdit} className={SELECT}>
            {PROVIDER_TYPES.map(pt => (
              <option key={pt.value} value={pt.value}>{pt.label}</option>
            ))}
          </select>
          {isEdit && (
            <p className="mt-1 text-xs text-muted-foreground">{t('provTypeLocked')}</p>
          )}
        </div>

        <div>
          <label htmlFor="prov-apikey" className={LABEL}>
            {isEdit ? t('labelApiKeyEdit') : t('labelApiKey')}
          </label>
          {isEdit && initial.has_api_key && !apiKey && (
            <p className="mb-1.5 flex items-center gap-1 text-xs text-muted-foreground">
              <KeyRound size={11} aria-hidden="true" /> {t('apiKeyAlreadySet')}
            </p>
          )}
          <input id="prov-apikey" type="password" value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
            placeholder={isEdit ? t('phUnchanged') : t('phApiKey')}
            className={INPUT} autoComplete="new-password" />
        </div>

        <div className="flex flex-wrap gap-x-6">
          <label className="flex cursor-pointer items-center gap-2 text-sm text-foreground pointer-coarse:min-h-11">
            <input type="checkbox" checked={isEnabled}
              onChange={(e) => setIsEnabled(e.target.checked)}
              className="h-4 w-4 rounded border-input accent-primary" />
            {t('labelEnabled')}
          </label>
          <label className="flex cursor-pointer items-center gap-2 text-sm text-foreground pointer-coarse:min-h-11">
            <input type="checkbox" checked={isDefault}
              onChange={(e) => setIsDefault(e.target.checked)}
              className="h-4 w-4 rounded border-input accent-primary" />
            {t('badgeDefault')}
          </label>
        </div>

        {noDefault && !isDefault && <p className="text-xs text-muted-foreground">{t('noDefaultProviderNote')}</p>}

        {error && <p role="alert" className="text-sm text-destructive">{error}</p>}

        <div className="flex items-center justify-end gap-2 border-t border-border pt-3">
          <Button type="button" variant="outline" size="sm" onClick={onClose} disabled={saving}>
            {t('cancel')}
          </Button>
          <Button type="submit" size="sm" disabled={saving}>
            {saving && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
            {isEdit ? t('saveChanges') : t('addProvider')}
          </Button>
        </div>
      </form>
    </Modal>
  )
}
