import { X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'

/** Holds the panel's place while the selected job's details load. */
export default function JobDetailsPlaceholder({ error, onClose }: { error: string | null; onClose?: () => void }) {
  const { t } = useI18n()
  return (
    <div className="flex items-start justify-between gap-2 p-4">
      <p role="status" className="text-sm text-muted-foreground">{error ?? t('loadingDetails')}</p>
      {onClose && (
        <Button type="button" variant="ghost" size="icon" onClick={onClose} aria-label={t('closeDetails')}>
          <X size={14} aria-hidden="true" />
        </Button>
      )}
    </div>
  )
}
