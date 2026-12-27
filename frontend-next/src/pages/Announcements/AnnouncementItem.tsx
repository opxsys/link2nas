import { BookOpen, CheckSquare, Loader2 } from 'lucide-react'
import TypeBadge from '@/components/common/TypeBadge'
import { Button } from '@/components/ui/button'
import { formatDate } from '@/lib/formatDate'
import { useI18n } from '@/i18n'
import { cn } from '@/lib/utils'
import type { UserAnnouncement } from '@/api/announcements'

interface Props {
  ann: UserAnnouncement
  busy: boolean
  onRead: () => void
  onAcknowledge: () => void
}

export default function AnnouncementItem({ ann, busy, onRead, onAcknowledge }: Props) {
  const { t, lang } = useI18n()
  const { read_at: read, acknowledged_at: acknowledged } = ann.user_status
  const toAcknowledge = ann.require_acknowledgement && !acknowledged

  return (
    <li className="py-3 [overflow-wrap:anywhere] first:pt-0 last:pb-0">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className={cn('text-sm text-foreground', read ? 'font-medium' : 'font-semibold')}>{ann.title}</h3>
        <TypeBadge type={ann.type} />
        {!read && (
          <span className="rounded-full border border-primary/30 bg-primary-soft px-2 py-0.5 text-xs font-medium text-primary">
            {t('annUnread')}
          </span>
        )}
      </div>
      <p className="mt-0.5 text-xs text-muted-foreground">
        {formatDate(ann.created_at, lang)}
        {read && ` · ${t('labelRead')}`}
        {acknowledged && ` · ${t('labelAcknowledged')}`}
      </p>
      <p className="mt-1.5 whitespace-pre-line text-sm text-foreground">{ann.body}</p>
      {(!read || toAcknowledge) && (
        <div className="mt-2 flex flex-wrap gap-2">
          {!read && (
            <Button variant="outline" size="sm" className="gap-1.5" disabled={busy} onClick={onRead}>
              {busy ? <Loader2 size={13} className="animate-spin" aria-hidden="true" /> : <BookOpen size={13} aria-hidden="true" />}
              {t('annMarkRead')}
            </Button>
          )}
          {toAcknowledge && (
            <Button variant="outline" size="sm" className="gap-1.5" disabled={busy} onClick={onAcknowledge}>
              {busy ? <Loader2 size={13} className="animate-spin" aria-hidden="true" /> : <CheckSquare size={13} aria-hidden="true" />}
              {t('annAcknowledge')}
            </Button>
          )}
        </div>
      )}
    </li>
  )
}
