import { Loader2 } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { Button, type ButtonProps } from '@/components/ui/button'
import { cn } from '@/lib/utils'

interface Props extends ButtonProps {
  icon: LucideIcon
  label: string
  busy?: boolean
  danger?: boolean
}

/** An action of a profile row: icon and words, never the icon alone. */
export default function RowAction({ icon: Icon, label, busy, danger, className, ...props }: Props) {
  return (
    <Button
      type="button"
      variant="ghost"
      size="sm"
      className={cn('gap-1.5 px-2.5', danger && 'text-destructive hover:text-destructive', className)}
      {...props}
    >
      {busy
        ? <Loader2 size={13} className="animate-spin" aria-hidden="true" />
        : <Icon size={13} aria-hidden="true" />}
      {label}
    </Button>
  )
}

/** The line that holds them, under what they act on. */
export const ROW_ACTIONS = 'flex w-full flex-wrap items-center gap-1 border-t border-border pt-2'
