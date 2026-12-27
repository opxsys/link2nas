import { useState } from 'react'
import { Trash2, Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { deleteUser } from '@/api/admin-users'
import type { RealUser } from './admin.types'
import { useI18n } from '@/i18n'
import Modal from '@/components/common/Modal'
import Notice from '@/components/common/Notice'
import { useSay } from '@/lib/serverMessages/useSay'

interface Props {
  user: RealUser
  onDeleted: (userId: string) => void
  onClose: () => void
}

export default function AdminUserDeleteModal({ user, onDeleted, onClose }: Props) {
  const { t } = useI18n()
  const say = useSay()
  const [deleting, setDeleting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function handleDelete() {
    setDeleting(true)
    setError(null)
    try {
      await deleteUser(user.id)
      onDeleted(user.id)
    } catch (err) {
      setError(err instanceof Error ? err.message : t('deleteFailed'))
      setDeleting(false)
    }
  }

  return (
    <Modal title={t('adminDeleteUserTitle')} onClose={onClose} busy={deleting}>
      <div className="flex flex-col gap-4 p-5">
        <div>
          <p className="text-sm text-foreground">
            {t('delete')} <span className="font-semibold [overflow-wrap:anywhere]">{user.display_name || user.email}</span> ?
          </p>
          {user.display_name && (
            <p className="mt-0.5 text-xs text-muted-foreground">{user.email}</p>
          )}
          <p className="mt-1.5 text-xs text-muted-foreground">
            {t('adminDeleteUserPermanent')}
          </p>
        </div>

        {error && <Notice tone="error" {...say(error, t('deleteFailed'))} onDismiss={() => setError(null)} />}

        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" size="sm" onClick={onClose} disabled={deleting}>
            {t('cancel')}
          </Button>
          <Button type="button" variant="destructive" size="sm" onClick={handleDelete} disabled={deleting}>
            {deleting
              ? <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />
              : <Trash2 size={13} className="mr-1.5" aria-hidden="true" />}
            {t('adminDeleteUserTitle')}
          </Button>
        </div>
      </div>
    </Modal>
  )
}
