import { useState } from 'react'
import { Trash2, Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { deleteDestinationConfig } from '@/api/destination-configs'
import type { DestinationConfig } from '@/api/destination-configs'
import { useErrorText } from '@/lib/serverMessages/useErrorText'
import { useI18n } from '@/i18n'
import Modal from '@/components/common/Modal'

interface Props {
  config: DestinationConfig
  onClose: () => void
  onDeleted: () => void
}

export default function DestinationDeleteModal({ config, onClose, onDeleted }: Props) {
  const { t } = useI18n()
  const errorText = useErrorText()
  const [deleting, setDeleting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function handleDelete() {
    setDeleting(true)
    setError(null)
    try {
      await deleteDestinationConfig(config.id)
      onDeleted()
      onClose()
    } catch (err) {
      setError(errorText(err, t('destinationDeleteFailed')))
    } finally {
      setDeleting(false)
    }
  }

  return (
    <Modal title={t('deleteDestination')} onClose={onClose}>
      <div className="p-5">
        <p className="text-sm text-foreground">
          {t('delete')} <span className="font-semibold">{config.name}</span>?
        </p>
        <p className="mt-1 text-xs text-muted-foreground">
          {t('deleteDestinationPermanent')}
        </p>
        {error && <p className="mt-3 text-sm text-destructive">{error}</p>}
        <div className="mt-4 flex items-center justify-end gap-2">
          <Button type="button" variant="outline" size="sm" onClick={onClose} disabled={deleting}>
            {t('cancel')}
          </Button>
          <Button type="button" variant="destructive" size="sm" onClick={handleDelete} disabled={deleting}>
            {deleting && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
            <Trash2 size={13} aria-hidden="true" />
            {t('deleteDestination')}
          </Button>
        </div>
      </div>
    </Modal>
  )
}
