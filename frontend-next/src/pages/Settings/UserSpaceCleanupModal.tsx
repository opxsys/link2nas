import { useState } from 'react'
import { Trash2, Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { cleanupPublicSpace } from '@/api/user-space'
import { useErrorText } from '@/lib/serverMessages/useErrorText'
import { useI18n } from '@/i18n'
import Modal from '@/components/common/Modal'

interface Props {
  fileCount: number
  onClose: () => void
  onCleaned: () => void
}

export default function UserSpaceCleanupModal({ fileCount, onClose, onCleaned }: Props) {
  const { t } = useI18n()
  const errorText = useErrorText()
  const [cleaning, setCleaning] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function handleCleanup() {
    setCleaning(true)
    setError(null)
    try {
      await cleanupPublicSpace()
      onCleaned()
      onClose()
    } catch (err) {
      setError(errorText(err, t('cleanupFailed')))
    } finally {
      setCleaning(false)
    }
  }

  const fileWord = fileCount !== 1 ? t('colFiles').toLowerCase() : t('colFile').toLowerCase()

  return (
    <Modal title={t('cleanUpTitle')} onClose={onClose}>
      <div className="p-5">
        <p className="text-sm text-foreground">
          {t('cleanUpConfirmPre')} <span className="font-semibold">{fileCount}</span> {fileWord} {t('cleanUpConfirmPost')}
        </p>
        <p className="mt-1 text-xs text-muted-foreground">
          {t('cleanUpPermanent')}
        </p>
        {error && <p className="mt-3 text-sm text-destructive">{error}</p>}
        <div className="mt-4 flex items-center justify-end gap-2">
          <Button type="button" variant="outline" size="sm" onClick={onClose} disabled={cleaning}>
            {t('cancel')}
          </Button>
          <Button type="button" variant="destructive" size="sm" onClick={handleCleanup} disabled={cleaning}>
            {cleaning && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
            <Trash2 size={13} aria-hidden="true" />
            {t('cleanUpBtn')}
          </Button>
        </div>
      </div>
    </Modal>
  )
}
