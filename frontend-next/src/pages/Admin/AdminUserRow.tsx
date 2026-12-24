import { Ban, UserCheck, Link2, Mail, KeyRound, BadgeCheck, Trash2, Loader2, Pencil } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Tooltip, TooltipTrigger, TooltipContent } from '@/components/ui/tooltip'
import type { RealUser } from './admin.types'
import { useI18n } from '@/i18n'

const BADGE = 'inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium'
const ROLE_CLASS: Record<string, string> = {
  super_admin: 'border-progress/30 bg-progress-soft text-progress',
  user:        'border-primary/30 bg-primary-soft text-primary',
}
const ICON_BTN = 'h-7 w-7'

function fmtDate(iso: string | null | undefined): string {
  return iso ? new Date(iso).toLocaleDateString() : '—'
}

function isExpired(iso: string | null | undefined): boolean {
  return Boolean(iso && new Date(iso) < new Date())
}

function TipBtn({ tip, className, disabled, onClick, children }: {
  tip: string
  className?: string
  disabled?: boolean
  onClick?: () => void
  children: React.ReactNode
}) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button variant="ghost" size="icon" className={`${ICON_BTN}${className ? ` ${className}` : ''}`}
          disabled={disabled} aria-label={tip} onClick={onClick}>
          {children}
        </Button>
      </TooltipTrigger>
      <TooltipContent>{tip}</TooltipContent>
    </Tooltip>
  )
}

export interface UserRowHandlers {
  onEdit: () => void
  onEnable: () => void
  onDisable: () => void
  onDelete: () => void
  onVerifyEmail: () => void
  onGetInvitationLink: () => void
  onSendInvitationEmail: () => void
  onGetResetLink: () => void
  onSendResetEmail: () => void
}

interface Props {
  user: RealUser
  isActing: boolean
  smtpAvailable: boolean
  handlers: UserRowHandlers
}

export default function AdminUserRow({ user, isActing, smtpAvailable, handlers }: Props) {
  const { t } = useI18n()
  const dis = isActing
  const expired = isExpired(user.account_expires_at)

  return (
    <tr className="border-b border-border last:border-0 hover:bg-muted/30">
      <td className="px-4 py-2.5">
        <p className="text-sm font-medium text-foreground">{user.display_name || user.email}</p>
        {user.display_name && <p className="text-xs text-muted-foreground">{user.email}</p>}
        {user.preferred_language && user.preferred_language !== 'en' && (
          <p className="text-xs uppercase text-muted-foreground">{user.preferred_language}</p>
        )}
      </td>
      <td className="px-4 py-2.5">
        <span className={`${BADGE} ${ROLE_CLASS[user.role] ?? ROLE_CLASS.user}`}>
          {user.is_super_admin ? t('adminRoleSuperAdmin') : t('roleUser')}
        </span>
      </td>
      <td className="px-4 py-2.5">
        <div className="flex flex-wrap gap-1">
          <span className={`${BADGE} ${user.is_active
            ? 'border-success/30 bg-success-soft text-success'
            : 'border-destructive/30 bg-destructive-soft text-destructive'}`}>
            {user.is_active ? t('badgeActive') : t('badgeDisabled')}
          </span>
          {expired && (
            <span className={`${BADGE} border-warning/30 bg-warning-soft text-warning`}>
              {t('badgeExpired')}
            </span>
          )}
        </div>
      </td>
      <td className="px-4 py-2.5 text-center text-xs">
        {user.email_verified
          ? <span className="text-success">✓</span>
          : <span className="text-muted-foreground">—</span>}
      </td>
      <td className="px-4 py-2.5 text-xs text-muted-foreground">{fmtDate(user.created_at)}</td>
      <td className="px-4 py-2.5 text-xs text-muted-foreground">
        {user.last_login_at ? fmtDate(user.last_login_at) : <span className="italic">{t('adminUserNever')}</span>}
      </td>
      <td className="px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-0.5">
          {isActing ? (
            <Loader2 size={14} className="animate-spin text-muted-foreground" aria-hidden="true" />
          ) : (
            <>
              <TipBtn tip={t('adminEditUser')} disabled={dis} onClick={handlers.onEdit}>
                <Pencil size={13} />
              </TipBtn>

              {user.is_active ? (
                <TipBtn tip={t('adminDisableAccount')} disabled={dis} onClick={handlers.onDisable}>
                  <Ban size={13} />
                </TipBtn>
              ) : (
                <TipBtn tip={t('adminEnableAccount')} disabled={dis} onClick={handlers.onEnable}>
                  <UserCheck size={13} />
                </TipBtn>
              )}

              {!user.email_verified && (
                <TipBtn tip={t('adminMarkEmailVerifiedTip')} disabled={dis} onClick={handlers.onVerifyEmail}>
                  <BadgeCheck size={13} />
                </TipBtn>
              )}

              <TipBtn tip={t('adminCopyInvitationLink')} disabled={dis} onClick={handlers.onGetInvitationLink}>
                <Link2 size={13} />
              </TipBtn>

              <TipBtn
                tip={smtpAvailable ? t('adminSendInvitationEmail') : t('adminSmtpNotAvailable')}
                className={!smtpAvailable ? 'opacity-40' : ''}
                disabled={dis || !smtpAvailable}
                onClick={handlers.onSendInvitationEmail}
              >
                <Mail size={13} />
              </TipBtn>

              <TipBtn tip={t('adminCopyResetLink')} disabled={dis} onClick={handlers.onGetResetLink}>
                <KeyRound size={13} />
              </TipBtn>

              <TipBtn
                tip={smtpAvailable ? t('adminSendResetEmail') : t('adminSmtpNotAvailable')}
                className={!smtpAvailable ? 'opacity-40' : ''}
                disabled={dis || !smtpAvailable}
                onClick={handlers.onSendResetEmail}
              >
                <Mail size={13} className="text-warning" />
              </TipBtn>

              <TipBtn tip={t('adminDeleteUserTip')} className="text-destructive hover:text-destructive"
                disabled={dis} onClick={handlers.onDelete}>
                <Trash2 size={13} />
              </TipBtn>
            </>
          )}
        </div>
      </td>
    </tr>
  )
}
