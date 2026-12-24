import { cn } from '@/lib/utils'

/** Unread announcements. The number is announced by the text of its button or link. */
export default function UnreadCount({ count, className }: { count: number; className?: string }) {
  if (count <= 0) return null
  return (
    <span
      aria-hidden="true"
      className={cn(
        'flex h-4 min-w-4 items-center justify-center rounded-full bg-sidebar-foreground px-1 text-[10px] font-semibold leading-none text-sidebar',
        className,
      )}
    >
      {count > 99 ? '99+' : count}
    </span>
  )
}
