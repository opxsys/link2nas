import { X } from 'lucide-react'
import { useI18n } from '@/i18n'

/** Closes a message. A full touch target that does not make the message taller. */
export default function DismissButton({ onClick }: { onClick: () => void }) {
  const { t } = useI18n()
  return (
    <button
      type="button"
      onClick={onClick}
      aria-label={t('dismiss')}
      className="inline-flex shrink-0 items-center justify-center rounded hover:opacity-70 focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring pointer-coarse:-my-2.5 pointer-coarse:min-h-11 pointer-coarse:min-w-11"
    >
      <X size={14} aria-hidden="true" />
    </button>
  )
}
