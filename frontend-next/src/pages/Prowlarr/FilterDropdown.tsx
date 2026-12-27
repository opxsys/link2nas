import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { ChevronDown } from 'lucide-react'
import { Button } from '@/components/ui/button'

interface Props {
  label: string
  active: boolean
  disabled?: boolean
  children: ReactNode
}

/** A button that opens a list of boxes to tick. Escape closes it and gives the focus back. */
export default function FilterDropdown({ label, active, disabled, children }: Props) {
  const [open, setOpen] = useState(false)
  const root = useRef<HTMLDivElement>(null)
  const button = useRef<HTMLButtonElement>(null)
  const panel = useId()

  useEffect(() => {
    if (!open) return
    function outside(event: Event) {
      if (!root.current?.contains(event.target as Node)) setOpen(false)
    }
    function escape(event: KeyboardEvent) {
      if (event.key !== 'Escape') return
      setOpen(false)
      button.current?.focus()
    }
    document.addEventListener('mousedown', outside)
    document.addEventListener('focusin', outside)
    document.addEventListener('keydown', escape)
    return () => {
      document.removeEventListener('mousedown', outside)
      document.removeEventListener('focusin', outside)
      document.removeEventListener('keydown', escape)
    }
  }, [open])

  return (
    // On a phone the list takes the width of the filter row, not of its button.
    <div ref={root} className="sm:relative">
      <Button
        ref={button}
        type="button"
        size="sm"
        variant={active ? 'selected' : 'outline'}
        disabled={disabled}
        aria-expanded={open}
        aria-controls={open ? panel : undefined}
        onClick={() => setOpen((value) => !value)}
      >
        {label}
        <ChevronDown size={12} aria-hidden="true" className={open ? 'rotate-180' : undefined} />
      </Button>
      {open && (
        <div
          id={panel}
          role="group"
          aria-label={label}
          className="absolute inset-x-0 top-full z-50 mt-1 rounded-md border border-border bg-popover sm:right-auto sm:min-w-56"
        >
          {children}
        </div>
      )}
    </div>
  )
}
