import { useState, useEffect, useCallback, useRef } from 'react'
import { Plus, Loader2 } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { listDestinationConfigs } from '@/api/destination-configs'
import type { DestinationConfig } from '@/api/destination-configs'
import { useErrorText } from '@/lib/serverMessages/useErrorText'
import { useI18n } from '@/i18n'
import DestinationRow from './DestinationRow'
import DestinationModal from './DestinationModal'
import DestinationDeleteModal from './DestinationDeleteModal'
import DismissButton from '@/components/common/DismissButton'

export default function DestinationSettings() {
  const { t } = useI18n()
  const errorText = useErrorText()
  const [configs, setConfigs] = useState<DestinationConfig[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [successMessage, setSuccessMessage] = useState<string | null>(null)
  const [modalTarget, setModalTarget] = useState<DestinationConfig | null | false>(false)
  const [deleteTarget, setDeleteTarget] = useState<DestinationConfig | null>(null)
  const successTimer = useRef<ReturnType<typeof setTimeout> | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      setConfigs(await listDestinationConfigs())
    } catch (err) {
      setError(errorText(err, t('destinationLoadFailed')))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => { load() }, [load])

  useEffect(() => {
    return () => {
      if (successTimer.current) clearTimeout(successTimer.current)
    }
  }, [])

  function handleSaved() {
    load()
    if (successTimer.current) clearTimeout(successTimer.current)
    setSuccessMessage(t('destinationSaved'))
    successTimer.current = setTimeout(() => setSuccessMessage(null), 4000)
  }

  return (
    <SectionCard
      title={t('sectionDestinations')}
      description={t('destinationsDesc')}
      actions={
        <Button variant="outline" size="sm" onClick={() => setModalTarget(null)}>
          <Plus size={13} aria-hidden="true" /> {t('addDestination')}
        </Button>
      }
    >
      {loading && (
        <div className="flex items-center gap-2 py-6 text-sm text-muted-foreground">
          <Loader2 size={14} className="animate-spin" aria-hidden="true" />
          {t('loadingDestinations')}
        </div>
      )}

      {!loading && error && (
        <div className="rounded-md border border-destructive/30 bg-destructive-soft px-3 py-2 text-sm text-destructive">
          {error}
        </div>
      )}

      {!loading && !error && configs.length === 0 && (
        <p className="py-4 text-sm text-muted-foreground italic">
          {t('noDestinationsConfigured')}
        </p>
      )}

      {!loading && !error && configs.length > 0 && (
        <div className="flex flex-col gap-3">
          {configs.map((config) => (
            <DestinationRow
              key={config.id}
              config={config}
              onEdit={() => setModalTarget(config)}
              onDelete={() => setDeleteTarget(config)}
              onReload={load}
            />
          ))}
        </div>
      )}

      {successMessage && (
        <div className="mt-3 flex items-center justify-between gap-2 rounded-md border border-success/30 bg-success-soft px-3 py-2 text-sm text-success">
          <span>{successMessage}</span>
          <DismissButton onClick={() => setSuccessMessage(null)} />
        </div>
      )}

      {modalTarget !== false && (
        <DestinationModal
          initial={modalTarget}
          noDefault={!loading && !configs.some(c => c.is_default)}
          onClose={() => setModalTarget(false)}
          onSaved={handleSaved}
        />
      )}

      {deleteTarget && (
        <DestinationDeleteModal
          config={deleteTarget}
          onClose={() => setDeleteTarget(null)}
          onDeleted={load}
        />
      )}
    </SectionCard>
  )
}
