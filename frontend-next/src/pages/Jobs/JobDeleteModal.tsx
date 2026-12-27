import { Trash2, Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'
import { jobName } from './jobs.types'
import type { RealJob } from '@/api/jobs'
import Modal from '@/components/common/Modal'

interface Props {
  job: RealJob
  pending: boolean
  onConfirm: () => void
  onClose: () => void
}

export default function JobDeleteModal({ job, pending, onConfirm, onClose }: Props) {
  const { t } = useI18n()
  return (
    <Modal title={t('deleteJobModalTitle')} onClose={onClose}>
      <div className="p-5">
        <p className="text-sm text-foreground">
          {t('deleteJobPrefix')} <span className="font-semibold">{jobName(job)}</span>?
        </p>
        <p className="mt-1 text-xs text-muted-foreground">
          {t('deleteJobPermanent')}
        </p>
        <div className="mt-4 flex justify-end gap-2">
          <Button type="button" variant="outline" size="sm" onClick={onClose} disabled={pending}>
            {t('cancel')}
          </Button>
          <Button type="button" variant="destructive" size="sm" onClick={onConfirm} disabled={pending}>
            {pending && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
            <Trash2 size={13} className="mr-1.5" aria-hidden="true" />
            {t('deleteJobConfirm')}
          </Button>
        </div>
      </div>
    </Modal>
  )
}
