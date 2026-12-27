import { BarChart2, CheckSquare, Loader2, Mail, Pencil, Trash2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import TypeBadge from '@/components/common/TypeBadge'
import { useI18n } from '@/i18n'
import { formatDate, formatDateTime } from '@/lib/formatDate'
import { cn } from '@/lib/utils'
import type { RealAnnouncement } from './admin.types'

const BADGE = 'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium'

interface Props {
  ann: RealAnnouncement
  /** The row is asking to confirm its deletion. */
  confirming: boolean
  deleting: boolean
  onEdit: () => void
  onTrack: () => void
  onDeleteAsk: () => void
  onDeleteConfirm: () => void
  onDeleteCancel: () => void
}

export default function AdminAnnouncementRow(props: Props) {
  const { ann, confirming, deleting } = props
  const { t, lang } = useI18n()

  return (
    <li className="flex flex-col gap-2 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="min-w-0 text-sm font-semibold text-foreground [overflow-wrap:anywhere]">{ann.title}</span>
        <TypeBadge type={ann.type} />
        <span className={cn(BADGE, ann.is_active
          ? 'border-success/30 bg-success-soft text-success'
          : 'border-border bg-muted text-muted-foreground')}>
          {ann.is_active ? t('badgeActive') : t('adminAnnInactive')}
        </span>
        {ann.require_acknowledgement && (
          <span className={cn(BADGE, 'border-primary/30 bg-primary-soft text-primary')}>
            <CheckSquare size={10} aria-hidden="true" /> {t('adminAnnRequiresAck')}
          </span>
        )}
        {ann.send_email && (
          <span className={cn(BADGE, 'border-border bg-muted text-muted-foreground')}>
            <Mail size={10} aria-hidden="true" /> {t('email')}
          </span>
        )}
      </div>
      <p className="text-xs text-muted-foreground">
        {t('colCreated')} : {formatDate(ann.created_at, lang)}
        {ann.starts_at && ` · ${t('adminAnnStartsAt')} : ${formatDateTime(ann.starts_at, lang)}`}
      </p>
      {confirming ? (
        <div role="group" aria-label={t('adminAnnDeleteConfirm')} className="flex flex-wrap items-center gap-2">
          <span className="text-sm text-foreground">{t('adminAnnDeleteConfirm')}</span>
          <Button size="sm" variant="destructive" className="gap-1.5" disabled={deleting} onClick={props.onDeleteConfirm}>
            {deleting && <Loader2 size={13} className="animate-spin" aria-hidden="true" />}
            {t('delete')}
          </Button>
          <Button size="sm" variant="outline" autoFocus disabled={deleting} onClick={props.onDeleteCancel}>{t('cancel')}</Button>
        </div>
      ) : (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" className="gap-1.5" onClick={props.onEdit} aria-label={`${t('adminEditShort')} : ${ann.title}`}>
            <Pencil size={13} aria-hidden="true" /> {t('adminEditShort')}
          </Button>
          <Button size="sm" variant="outline" className="gap-1.5" onClick={props.onTrack} aria-label={`${t('adminAnnTracking')} : ${ann.title}`}>
            <BarChart2 size={13} aria-hidden="true" /> {t('adminAnnTracking')}
          </Button>
          <Button size="sm" variant="ghost" className="gap-1.5 text-destructive hover:text-destructive" onClick={props.onDeleteAsk} aria-label={`${t('delete')} : ${ann.title}`}>
            <Trash2 size={13} aria-hidden="true" /> {t('delete')}
          </Button>
        </div>
      )}
    </li>
  )
}
