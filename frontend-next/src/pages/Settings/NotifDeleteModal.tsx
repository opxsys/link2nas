import { useState } from 'react'
import { Trash2, Loader2, AlertTriangle } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useErrorText } from '@/lib/serverMessages/useErrorText'
import { useI18n } from '@/i18n'
import Modal from '@/components/common/Modal'

interface Props {
  title: string
  description: string
  linkedCount?: number
  onClose: () => void
  onConfirm: () => Promise<void>
}

export default function NotifDeleteModal({ title, description, linkedCount = 0, onClose, onConfirm }: Props) {
  const { t } = useI18n()
  const errorText = useErrorText()
  const [deleting, setDeleting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function handleConfirm() {
    setDeleting(true)
    setError(null)
    try {
      await onConfirm()
      onClose()
    } catch (err) {
      setError(errorText(err, t('deleteFailed')))
      setDeleting(false)
    }
  }

  return (
    <Modal title={title} onClose={onClose}>
      <div className="p-5">
        <p className="text-sm text-muted-foreground">{description}</p>
        {linkedCount > 0 && (
          <div className="mt-3 flex items-start gap-2 rounded-md border border-warning/30 bg-warning-soft px-3 py-2.5 text-xs text-warning">
            <AlertTriangle size={13} className="mt-0.5 shrink-0" aria-hidden="true" />
            <span>
              {t('notifLinkedPre')} <strong>{linkedCount}</strong>{' '}
              {linkedCount > 1 ? t('notifLinkedRuleN') : t('notifLinkedRule1')}
            </span>
          </div>
        )}
        {error && (
          <p className="mt-3 rounded-md border border-destructive/30 bg-destructive-soft px-3 py-2 text-xs text-destructive">
            {error}
          </p>
        )}
        <div className="mt-4 flex justify-end gap-2">
          <Button type="button" variant="outline" size="sm" onClick={onClose} disabled={deleting}>
            {t('cancel')}
          </Button>
          <Button type="button" variant="destructive" size="sm" onClick={handleConfirm} disabled={deleting}>
            {deleting
              ? <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />
              : <Trash2 size={13} className="mr-1.5" aria-hidden="true" />}
            {t('delete')}
          </Button>
        </div>
      </div>
    </Modal>
  )
}
