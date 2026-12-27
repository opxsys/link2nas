import { useState } from 'react'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { createApiKey } from '@/api/user-api-keys'
import type { CreatedApiKey } from '@/api/user-api-keys'
import { useErrorText } from '@/lib/serverMessages/useErrorText'
import { useI18n } from '@/i18n'
import Modal from '@/components/common/Modal'
import { FIELD } from '@/components/ui/field'

const INPUT = FIELD

interface Props {
  onClose: () => void
  onCreated: (created: CreatedApiKey) => void
}

export default function CreateApiKeyModal({ onClose, onCreated }: Props) {
  const { t } = useI18n()
  const errorText = useErrorText()

  const SCOPES = [
    { value: 'qbittorrent:write', label: 'qBittorrent / Prowlarr', description: t('qbtScopeDesc') },
  ]

  const [name, setName]     = useState('')
  const [scopes, setScopes] = useState<string[]>(['qbittorrent:write'])
  const [saving, setSaving] = useState(false)
  const [error, setError]   = useState<string | null>(null)

  function toggleScope(scope: string) {
    setScopes(prev =>
      prev.includes(scope) ? prev.filter(s => s !== scope) : [...prev, scope]
    )
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (!name.trim()) { setError(t('nameRequired')); return }
    if (scopes.length === 0) { setError(t('apiKeyScopeRequired')); return }

    setSaving(true)
    setError(null)
    try {
      const created = await createApiKey({ name: name.trim(), scopes })
      onCreated(created)
    } catch (err) {
      setError(errorText(err, t('apiKeyCreationFailed')))
      setSaving(false)
    }
  }

  return (
    <Modal title={t('newApiKeyTitle')} onClose={onClose} size="md" dismissOnBackdrop={false}>
      <form onSubmit={handleSubmit} className="flex flex-col gap-5 p-5">
        <div>
          <label htmlFor="key-name" className="mb-1.5 block text-xs font-medium text-foreground">{t('colName')}</label>
          <input
            id="key-name"
            type="text"
            value={name}
            onChange={e => setName(e.target.value)}
            placeholder={t('phKeyName')}
            maxLength={120}
            disabled={saving}
            className={INPUT}
            data-autofocus
          />
        </div>

        <div>
          <p className="mb-2 text-xs font-medium text-foreground">{t('labelScopes')}</p>
          <div className="flex flex-col gap-2.5">
            {SCOPES.map(s => (
              <label key={s.value} className="flex cursor-pointer items-start gap-3 pointer-coarse:min-h-11">
                <input
                  type="checkbox"
                  checked={scopes.includes(s.value)}
                  onChange={() => toggleScope(s.value)}
                  disabled={saving}
                  className="mt-0.5 h-4 w-4 rounded border-input accent-primary disabled:opacity-50"
                />
                <div>
                  <p className="text-sm font-medium text-foreground">{s.label}</p>
                  <p className="text-xs text-muted-foreground">{s.description}</p>
                </div>
              </label>
            ))}
          </div>
        </div>

        {error && (
          <p className="rounded-md border border-destructive/30 bg-destructive-soft px-3 py-2 text-xs text-destructive">
            {error}
          </p>
        )}

        <div className="flex justify-end gap-2 border-t border-border pt-4">
          <Button type="button" variant="outline" size="sm" onClick={onClose} disabled={saving}>{t('cancel')}</Button>
          <Button type="submit" size="sm" disabled={saving}>
            {saving && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
            {t('createKey')}
          </Button>
        </div>
      </form>
    </Modal>
  )
}
