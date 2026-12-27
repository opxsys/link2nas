import { useState, useEffect, useCallback } from 'react'
import { Plus, Loader2, Trash2 } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { ApiError } from '@/api/client'
import {
  listAdminOidcProviders,
  deleteAdminOidcProvider,
  testAdminOidcProviderDiscovery,
} from '@/api/admin-oidc-providers'
import Loading from '@/components/common/Loading'
import Notice from '@/components/common/Notice'
import ServerError from '@/components/common/ServerError'
import { useI18n } from '@/i18n'
import AdminSsoProviderRow from './AdminSsoProviderRow'
import AdminSsoProviderForm from './AdminSsoProviderForm'
import type { AdminOidcProvider } from './admin.types'
import Modal from '@/components/common/Modal'

interface DiscoveryResult {
  ok: boolean
  error?: string
}

export default function AdminSso() {
  const { t } = useI18n()

  const [providers, setProviders]     = useState<AdminOidcProvider[]>([])
  const [loading, setLoading]         = useState(true)
  const [loadError, setLoadError]     = useState<string | null>(null)

  const [formOpen, setFormOpen]       = useState(false)
  const [editing, setEditing]         = useState<AdminOidcProvider | null>(null)

  const [deleteTarget, setDeleteTarget] = useState<AdminOidcProvider | null>(null)
  const [deletePending, setDeletePending] = useState(false)
  const [deleteError, setDeleteError] = useState<{ inUse: boolean; raw: string } | null>(null)

  const [testPending, setTestPending] = useState<Record<string, boolean>>({})
  const [testResults, setTestResults] = useState<Record<string, DiscoveryResult>>({})

  const load = useCallback(async () => {
    setLoading(true)
    setLoadError(null)
    try {
      setProviders(await listAdminOidcProviders())
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  function openCreate() { setEditing(null); setFormOpen(true) }
  function openEdit(p: AdminOidcProvider) { setEditing(p); setFormOpen(true) }
  function closeForm() { setFormOpen(false); setEditing(null) }

  function handleSaved(p: AdminOidcProvider) {
    closeForm()
    load()
  }

  function openDelete(p: AdminOidcProvider) {
    setDeleteTarget(p)
    setDeleteError(null)
  }

  async function handleDelete() {
    if (!deleteTarget) return
    setDeletePending(true)
    setDeleteError(null)
    try {
      await deleteAdminOidcProvider(deleteTarget.id)
      setDeleteTarget(null)
      load()
    } catch (err) {
      // A provider still linked to accounts is refused with 409.
      setDeleteError(err instanceof ApiError && err.status === 409
        ? { inUse: true, raw: '' }
        : { inUse: false, raw: err instanceof Error ? err.message : '' })
    } finally {
      setDeletePending(false)
    }
  }

  async function handleTest(p: AdminOidcProvider) {
    setTestPending(prev => ({ ...prev, [p.id]: true }))
    try {
      const result = await testAdminOidcProviderDiscovery(p.id)
      setTestResults(prev => ({ ...prev, [p.id]: result }))
    } catch {
      setTestResults(prev => ({ ...prev, [p.id]: { ok: false, error: t('adminSsoDiscoveryFailed') } }))
    } finally {
      setTestPending(prev => ({ ...prev, [p.id]: false }))
    }
  }

  return (
    <>
      <SectionCard
        title={t('adminSsoTitle')}
        description={t('adminSsoSubtitle')}
        actions={
          <Button type="button" size="sm" onClick={openCreate}>
            <Plus size={13} className="mr-1.5" aria-hidden="true" />
            {t('adminSsoAddProvider')}
          </Button>
        }
      >
        {loading ? (
          <Loading label={t('adminSsoLoadingProviders')} />
        ) : loadError !== null ? (
          <ServerError raw={loadError} fallback={t('adminSsoLoadFailed')}>
            <Button variant="outline" size="sm" onClick={load}>{t('retry')}</Button>
          </ServerError>
        ) : providers.length === 0 ? (
          <p className="py-2 text-sm text-muted-foreground">{t('adminSsoNoProviders')}</p>
        ) : (
          <ul className="flex flex-col gap-2">
            {providers.map((p) => (
              <AdminSsoProviderRow
                key={p.id}
                provider={p}
                testResult={testResults[p.id] ?? null}
                testPending={testPending[p.id] ?? false}
                onEdit={() => openEdit(p)}
                onDelete={() => openDelete(p)}
                onTest={() => handleTest(p)}
              />
            ))}
          </ul>
        )}
      </SectionCard>

      {formOpen && (
        <AdminSsoProviderForm
          provider={editing}
          onSaved={handleSaved}
          onClose={closeForm}
        />
      )}

      {deleteTarget && (
        <Modal title={t('adminSsoDeleteConfirmTitle')} onClose={() => setDeleteTarget(null)}>
          <div className="p-5">
            <p className="text-sm text-foreground">
              {t('adminSsoDeleteConfirmBody')}{' '}
              <span className="font-semibold [overflow-wrap:anywhere]">{deleteTarget.name}</span> ?
            </p>
            {deleteError && (deleteError.inUse
              ? <Notice className="mt-3" tone="error" text={t('adminSsoDeleteInUse')} />
              : <ServerError className="mt-3" raw={deleteError.raw} fallback={t('adminSsoDeleteFailed')} />)}
            <div className="mt-4 flex justify-end gap-2">
              <Button type="button" variant="outline" size="sm" onClick={() => setDeleteTarget(null)} disabled={deletePending}>
                {t('adminSsoCancel')}
              </Button>
              <Button type="button" variant="destructive" size="sm" onClick={handleDelete} disabled={deletePending}>
                {deletePending && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
                <Trash2 size={13} className="mr-1.5" aria-hidden="true" />
                {t('delete')}
              </Button>
            </div>
          </div>
        </Modal>
      )}
    </>
  )
}
