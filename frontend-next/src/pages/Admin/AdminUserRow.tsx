import { BadgeCheck, CircleSlash, Loader2, MailQuestion, MoreHorizontal, Pencil, TimerOff, UserCheck } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'
import { formatDate } from '@/lib/formatDate'
import { cn } from '@/lib/utils'
import type { RealUser } from './admin.types'

function Badge({ icon: Icon, tone, children }: { icon?: LucideIcon; tone: string; children: string }) {
  return (
    <span className={cn('inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium', tone)}>
      {Icon && <Icon size={11} aria-hidden="true" />}
      {children}
    </span>
  )
}

interface Props {
  user: RealUser
  busy: boolean
  onEdit: () => void
  /** Takes the button, where the focus returns. */
  onActions: (button: HTMLElement) => void
}

export default function AdminUserRow({ user, busy, onEdit, onActions }: Props) {
  const { t, lang } = useI18n()
  const expired = Boolean(user.account_expires_at && new Date(user.account_expires_at) < new Date())
  const name = user.display_name || user.email

  return (
    <li className="user-row px-4 py-3">
      <div className="min-w-0 [overflow-wrap:anywhere]">
        <p className="text-sm font-semibold text-foreground">{name}</p>
        {user.display_name && <p className="text-xs text-muted-foreground">{user.email}</p>}
        <div className="mt-1.5 flex flex-wrap gap-1">
          {user.is_super_admin && <Badge tone="border-progress/30 bg-progress-soft text-progress">{t('adminRoleSuperAdmin')}</Badge>}
          {user.is_active
            ? <Badge icon={UserCheck} tone="border-success/30 bg-success-soft text-success">{t('badgeActive')}</Badge>
            : <Badge icon={CircleSlash} tone="border-destructive/30 bg-destructive-soft text-destructive">{t('badgeDisabled')}</Badge>}
          {expired && <Badge icon={TimerOff} tone="border-warning/30 bg-warning-soft text-warning">{t('badgeExpired')}</Badge>}
          {user.email_verified
            ? <Badge icon={BadgeCheck} tone="border-border bg-muted text-muted-foreground">{t('adminEmailVerifiedChk')}</Badge>
            : <Badge icon={MailQuestion} tone="border-warning/30 bg-warning-soft text-warning">{t('adminStatUnverified')}</Badge>}
        </div>
      </div>

      <dl className="text-xs text-muted-foreground">
        <div className="flex gap-1">
          <dt>{t('colCreated')} :</dt>
          <dd>{formatDate(user.created_at, lang) ?? '—'}</dd>
        </div>
        <div className="flex gap-1">
          <dt>{t('adminColLastLogin')} :</dt>
          <dd>{formatDate(user.last_login_at, lang) ?? t('adminUserNever')}</dd>
        </div>
        {user.preferred_language && user.preferred_language !== 'en' && (
          <div className="flex gap-1">
            <dt>{t('language')} :</dt>
            <dd>{user.preferred_language === 'fr' ? 'Français' : user.preferred_language.toUpperCase()}</dd>
          </div>
        )}
      </dl>

      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" className="gap-1.5" disabled={busy} onClick={onEdit}
          aria-label={`${t('adminEditUser')} : ${name}`}>
          <Pencil size={13} aria-hidden="true" />
          {t('adminEditShort')}
        </Button>
        {/* Not disabled while busy: it must be able to take the focus back. */}
        <Button size="sm" variant="outline" className="gap-1.5" aria-disabled={busy || undefined} data-actions={user.id}
          onClick={(event) => { if (!busy) onActions(event.currentTarget) }}
          aria-haspopup="dialog" aria-label={`${t('colActions')} : ${name}`}>
          {busy
            ? <Loader2 size={13} className="animate-spin" aria-hidden="true" />
            : <MoreHorizontal size={13} aria-hidden="true" />}
          {t('colActions')}
        </Button>
      </div>
    </li>
  )
}
