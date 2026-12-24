import { useState } from 'react'
import { Trash2, X, Loader2, XCircle } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { deleteUser } from '@/api/admin-users'
import type { RealUser } from './admin.types'
import { useI18n } from '@/i18n'
import Modal from '@/components/common/Modal'

interface Props {
  user: RealUser
  onDeleted: (userId: string) => void
  onClose: () => void
}

export default function AdminUserDeleteModal({ user, onDeleted, onClose }: Props) {
  const { t } = useI18n()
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
            {t('delete')} <span className="font-semibold">{user.display_name || user.email}</span>?
          </p>
          {user.display_name && (
            <p className="mt-0.5 text-xs text-muted-foreground">{user.email}</p>
          )}
          <p className="mt-1.5 text-xs text-muted-foreground">
            {t('adminDeleteUserPermanent')}
          </p>
        </div>

        {error && (
          <div className="flex items-center gap-2 rounded-md border border-destructive/30 bg-destructive-soft px-3 py-2.5 text-sm text-destructive">
            <XCircle size={15} className="shrink-0" aria-hidden="true" />
            <span className="flex-1">{error}</span>
            <button
              type="button"
              onClick={() => setError(null)}
              className="ml-1 shrink-0 rounded hover:opacity-70 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              aria-label={t('dismiss')}
            >
              <X size={13} aria-hidden="true" />
            </button>
          </div>
        )}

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
