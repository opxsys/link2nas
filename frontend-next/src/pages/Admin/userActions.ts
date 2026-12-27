// What can be done to an account, and when. The order is the order shown.
import { BadgeCheck, Ban, KeyRound, Link2, Mail, Send, Trash2, UserCheck } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import type { TranslationKey } from '@/i18n'
import type { RealUser } from './admin.types'

export type UserAction =
  | 'disable' | 'enable' | 'verifyEmail' | 'invitationLink' | 'invitationEmail'
  | 'resetLink' | 'resetEmail' | 'delete'

export interface UserActionItem {
  id: UserAction
  labelKey: TranslationKey
  icon: LucideIcon
  /** Needs a mail server. */
  mail?: true
  danger?: true
}

export function userActions(user: RealUser): UserActionItem[] {
  return [
    user.is_active
      ? { id: 'disable', labelKey: 'adminDisableAccount', icon: Ban }
      : { id: 'enable', labelKey: 'adminEnableAccount', icon: UserCheck },
    ...(user.email_verified
      ? []
      : [{ id: 'verifyEmail' as const, labelKey: 'adminMarkEmailVerifiedTip' as const, icon: BadgeCheck }]),
    { id: 'invitationLink', labelKey: 'adminCopyInvitationLink', icon: Link2 },
    { id: 'invitationEmail', labelKey: 'adminSendInvitationEmail', icon: Mail, mail: true },
    { id: 'resetLink', labelKey: 'adminCopyResetLink', icon: KeyRound },
    { id: 'resetEmail', labelKey: 'adminSendResetEmail', icon: Send, mail: true },
    { id: 'delete', labelKey: 'adminDeleteUserTip', icon: Trash2, danger: true },
  ]
}
