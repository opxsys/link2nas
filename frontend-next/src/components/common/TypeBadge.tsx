import { ANNOUNCEMENT_TYPES } from '@/lib/announcementTypes'
import { useI18n } from '@/i18n'
import { cn } from '@/lib/utils'

/** What kind of announcement this is, in the user's words. */
export default function TypeBadge({ type }: { type: string }) {
  const { t } = useI18n()
  const known = ANNOUNCEMENT_TYPES[type] ?? ANNOUNCEMENT_TYPES.news
  return (
    <span className={cn('inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium', known.cls)}>
      {t(known.labelKey)}
    </span>
  )
}
