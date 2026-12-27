import { Button } from '@/components/ui/button'
import Modal from '@/components/common/Modal'
import { useI18n } from '@/i18n'
import { cn } from '@/lib/utils'
import type { RealUser } from './admin.types'
import { userActions, type UserAction } from './userActions'

interface Props {
  user: RealUser
  smtpAvailable: boolean
  onPick: (action: UserAction) => void
  onClose: () => void
}

/** Every action on an account, written out. */
export default function AdminUserActions({ user, smtpAvailable, onPick, onClose }: Props) {
  const { t } = useI18n()
  return (
    <Modal title={user.display_name || user.email} onClose={onClose}>
      <div className="p-2">
        <ul>
          {userActions(user).map(({ id, labelKey, icon: Icon, mail, danger }) => (
            <li key={id} className={cn(danger && 'mt-1 border-t border-border pt-1')}>
              <Button
                type="button"
                variant="ghost"
                className={cn('h-auto min-h-9 w-full justify-start gap-3 whitespace-normal px-3 py-2 text-left pointer-coarse:min-h-11', danger && 'text-destructive hover:text-destructive')}
                disabled={mail && !smtpAvailable}
                onClick={() => onPick(id)}
              >
                <Icon size={15} aria-hidden="true" className="shrink-0" />
                {t(labelKey)}
              </Button>
            </li>
          ))}
        </ul>
        {!smtpAvailable && <p className="px-3 pb-2 pt-1 text-xs text-muted-foreground">{t('adminSmtpEmailWarning')}</p>}
      </div>
    </Modal>
  )
}
