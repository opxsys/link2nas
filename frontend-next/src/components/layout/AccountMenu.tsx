import { useState } from 'react'
import AccountDialog from './AccountDialog'
import { useMe } from '@/lib/useMe'
import { cn } from '@/lib/utils'
import { useI18n } from '@/i18n'

interface Props {
  /** Open side menu, folded side menu, or phone top bar. */
  variant: 'open' | 'folded' | 'header'
}

/** Who is signed in; opens the account window. */
export default function AccountMenu({ variant }: Props) {
  const [open, setOpen] = useState(false)
  const { me } = useMe()
  const { t } = useI18n()
  const name = me?.display_name || me?.email || t('accountShort')
  const roleLabel = me?.role === 'super_admin' ? t('roleSuperAdmin')
    : me?.role === 'user' ? t('roleUser')
    : me?.role ?? t('roleAdministrator')

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-haspopup="dialog"
        data-account
        className={cn(
          'flex min-w-0 items-center gap-2 rounded-md p-1.5 text-sidebar-foreground transition-colors hover:bg-sidebar-active pointer-coarse:min-h-11 pointer-coarse:min-w-11',
          variant === 'open' && 'w-full gap-3 text-left',
          variant === 'folded' && 'w-full flex-col gap-1 text-xs',
        )}
      >
        <span
          aria-hidden="true"
          className="flex h-7 w-7 shrink-0 select-none items-center justify-center rounded-full bg-sidebar-active text-xs font-semibold"
        >
          {name.charAt(0).toUpperCase()}
        </span>
        {variant === 'open' && (
          <span className="min-w-0">
            <span className="block truncate text-xs font-semibold">{name}</span>
            <span className="block truncate text-xs text-sidebar-muted">{roleLabel}</span>
          </span>
        )}
        {variant === 'folded' && <span className="max-w-full truncate">{t('accountShort')}</span>}
        {variant === 'header' && <span className="hidden max-w-[140px] truncate text-sm min-[400px]:inline">{name}</span>}
        {/* Says what the button is, whatever it shows. */}
        {variant !== 'folded' && <span className="sr-only"> — {t('accountShort')}</span>}
      </button>
      {open && <AccountDialog name={name} roleLabel={roleLabel} onClose={() => setOpen(false)} />}
    </>
  )
}
