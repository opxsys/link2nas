import { useEffect, useId, useLayoutEffect, useRef, type ReactNode } from 'react'
import { X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'
import { cn } from '@/lib/utils'

const WIDTHS = { sm: 'max-w-sm', md: 'max-w-md', lg: 'max-w-lg' }

interface Props {
  title: ReactNode
  onClose: () => void
  children: ReactNode
  size?: keyof typeof WIDTHS
  /** While a request runs, Escape and the backdrop do not close the window. */
  busy?: boolean
  /** A click beside the window closes it. Off where a half-filled form must survive it. */
  dismissOnBackdrop?: boolean
  /** Takes the whole screen; its content scrolls under the title. */
  sheet?: boolean
}

/** Native modal window: the focus goes in, stays in (the page behind is inert)
 *  and returns to the button that opened it; Escape closes. */
export default function Modal({ title, onClose, children, size = 'sm', busy = false, dismissOnBackdrop = true, sheet = false }: Props) {
  const { t } = useI18n()
  const titleId = useId()
  const dialog = useRef<HTMLDialogElement>(null)
  const alive = useRef(true)

  useLayoutEffect(() => {
    const opener = document.activeElement as HTMLElement | null
    const node = dialog.current
    alive.current = true
    node?.showModal()
    return () => {
      alive.current = false
      node?.close()
      if (opener?.isConnected) opener.focus()
    }
  }, [])

  // React's autoFocus runs before the window is shown; do it once it is.
  useEffect(() => {
    dialog.current?.querySelector<HTMLElement>('[data-autofocus]')?.focus()
  }, [])

  return (
    <dialog
      ref={dialog}
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      onCancel={(event) => { event.preventDefault(); if (!busy) onClose() }}
      // A browser may close it despite the above: follow it.
      onClose={() => { if (alive.current && !dialog.current?.open) onClose() }}
      onMouseDown={(event) => {
        if (dismissOnBackdrop && !busy && event.target === event.currentTarget) onClose()
      }}
      className={cn(
        'bg-card p-0 text-left text-foreground',
        sheet ? 'm-0 h-full max-h-none w-full max-w-none' : cn('w-[calc(100vw-2rem)] rounded-lg border border-border', WIDTHS[size]),
      )}
    >
      <div className={cn(sheet && 'flex h-full flex-col')}>
        <div className="flex items-center justify-between gap-3 border-b border-border px-5 py-3">
          <h2 id={titleId} className="min-w-0 text-lg font-semibold">{title}</h2>
          <Button type="button" variant="ghost" size="icon" className="h-8 w-8 shrink-0" onClick={onClose} disabled={busy} aria-label={t('close')}>
            <X size={16} aria-hidden="true" />
          </Button>
        </div>
        {sheet ? <div className="min-h-0 flex-1 overflow-y-auto">{children}</div> : children}
      </div>
    </dialog>
  )
}
