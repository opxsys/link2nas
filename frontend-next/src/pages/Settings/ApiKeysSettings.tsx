import { useState, useEffect, useCallback, useRef } from 'react'
import { Plus, Loader2, AlertCircle, RefreshCw, CheckCircle2 } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { listMyApiKeys, revokeApiKey, deleteApiKey } from '@/api/user-api-keys'
import { invalidateQbtWriteKeyStatus } from '@/lib/useQbtWriteKeyStatus'
import type { UserApiKey, CreatedApiKey } from '@/api/user-api-keys'
import { useErrorText } from '@/lib/serverMessages/useErrorText'
import { useI18n } from '@/i18n'
import CreateApiKeyModal from './CreateApiKeyModal'
import NewKeyReveal from './NewKeyReveal'
import ApiKeyRow from './ApiKeyRow'
import DismissButton from '@/components/common/DismissButton'

type ConfirmState = { keyId: string; keyName: string; action: 'revoke' | 'delete' } | null

export default function ApiKeysSettings() {
  const { t } = useI18n()
  const errorText = useErrorText()
  const [keys, setKeys]           = useState<UserApiKey[] | null>(null)
  const [loading, setLoading]     = useState(true)
  const [fetchError, setFetchError] = useState<string | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [newKey, setNewKey]       = useState<CreatedApiKey | null>(null)
  const [confirm, setConfirm]     = useState<ConfirmState>(null)
  const [acting, setActing]       = useState<string | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const [actionSuccess, setActionSuccess] = useState<string | null>(null)
  const successTimer = useRef<ReturnType<typeof setTimeout> | null>(null)

  const fetchKeys = useCallback(async () => {
    setLoading(true)
    setFetchError(null)
    try {
      setKeys(await listMyApiKeys())
    } catch (err) {
      setFetchError(errorText(err, t('apiKeyLoadFailed')))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => { fetchKeys() }, [fetchKeys])

  useEffect(() => () => { if (successTimer.current) clearTimeout(successTimer.current) }, [])

  function showSuccess(msg: string) {
    if (successTimer.current) clearTimeout(successTimer.current)
    setActionSuccess(msg)
    successTimer.current = setTimeout(() => setActionSuccess(null), 4000)
  }

  function handleCreated(created: CreatedApiKey) {
    setCreateOpen(false)
    setNewKey(created)
    fetchKeys()
    invalidateQbtWriteKeyStatus()
  }

  async function handleConfirmedAction() {
    if (!confirm) return
    const { keyId, action } = confirm
    setActing(keyId)
    setActionError(null)
    setActionSuccess(null)
    setConfirm(null)
    try {
      if (action === 'revoke') {
        await revokeApiKey(keyId)
      } else {
        await deleteApiKey(keyId)
      }
      fetchKeys()
      invalidateQbtWriteKeyStatus()
      showSuccess(action === 'revoke' ? t('apiKeyRevoked') : t('apiKeyDeleted'))
    } catch (err) {
      setActionError(errorText(err, t('apiKeyActionFailed')))
    } finally {
      setActing(null)
    }
  }

  return (
    <>
      <SectionCard
        title={t('sectionApiKeys')}
        description={t('apiKeysDesc')}
        actions={
          <Button variant="outline" size="sm" onClick={() => setCreateOpen(true)}>
            <Plus size={13} aria-hidden="true" /> {t('createKey')}
          </Button>
        }
        bodyClassName="p-0"
      >
        {newKey && (
          <div className="border-b border-border p-4">
            <NewKeyReveal
              keyName={newKey.name}
              rawKey={newKey.key}
              onDismiss={() => setNewKey(null)}
            />
          </div>
        )}

        {actionSuccess && (
          <div className="flex items-center justify-between gap-2 border-b border-border bg-success-soft px-4 py-3 text-xs text-success">
            <span className="flex items-center gap-2">
              <CheckCircle2 size={13} aria-hidden="true" />
              {actionSuccess}
            </span>
            <DismissButton onClick={() => setActionSuccess(null)} />
          </div>
        )}

        {actionError && (
          <div className="flex items-center justify-between gap-2 border-b border-border bg-destructive-soft px-4 py-3 text-xs text-destructive">
            <span className="flex items-center gap-2">
              <AlertCircle size={13} aria-hidden="true" />
              {actionError}
            </span>
            <DismissButton onClick={() => setActionError(null)} />
          </div>
        )}

        {loading && (
          <div className="flex items-center gap-2 px-4 py-8 text-muted-foreground">
            <Loader2 size={16} className="animate-spin" aria-hidden="true" />
            <span className="text-sm">{t('loadingApiKeys')}</span>
          </div>
        )}

        {fetchError && !loading && (
          <div className="flex items-center justify-between px-4 py-6">
            <span className="flex items-center gap-2 text-sm text-destructive">
              <AlertCircle size={14} aria-hidden="true" /> {fetchError}
            </span>
            <Button variant="outline" size="sm" onClick={fetchKeys}>
              <RefreshCw size={13} className="mr-1.5" aria-hidden="true" /> {t('retry')}
            </Button>
          </div>
        )}

        {!loading && !fetchError && keys !== null && (keys.length === 0 ? (
          <p className="px-4 py-8 text-center text-sm text-muted-foreground">{t('noApiKeys')}</p>
        ) : (
          <ul className="divide-y divide-border">
            {keys.map((key) => (
              <ApiKeyRow
                key={key.id}
                item={key}
                acting={acting === key.id}
                confirming={confirm?.keyId === key.id ? confirm.action : null}
                onAsk={(action) => setConfirm({ keyId: key.id, keyName: key.name, action })}
                onConfirm={handleConfirmedAction}
                onCancel={() => setConfirm(null)}
              />
            ))}
          </ul>
        ))}

        <p className="border-t border-border px-4 py-3 text-xs text-muted-foreground">
          {t('revokeNote')}
        </p>
      </SectionCard>

      {createOpen && (
        <CreateApiKeyModal
          onClose={() => setCreateOpen(false)}
          onCreated={handleCreated}
        />
      )}
    </>
  )
}
