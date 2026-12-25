import { useCallback, useEffect, useRef } from 'react'
import type { KeyboardEvent } from 'react'

/**
 * Keyboard users are taken to the panel they open, and back to the row when it
 * closes. A mouse selection, or one made by a magnet, never moves the focus.
 */
export function usePanelFocus(selectedJobId: string | null, close: () => void) {
  const panel = useRef<HTMLDivElement>(null)
  const opener = useRef<HTMLElement | null>(null)
  const wanted = useRef(false)

  const opening = useCallback((fromKeyboard: boolean) => {
    wanted.current = fromKeyboard
    opener.current = fromKeyboard ? (document.activeElement as HTMLElement | null) : null
  }, [])

  useEffect(() => {
    if (selectedJobId && wanted.current) {
      wanted.current = false
      panel.current?.focus()
    } else if (!selectedJobId && opener.current) {
      // Only if the focus is still with the detail that closed: the column
      // beside the list stays on screen, the rest of it is gone.
      const at = document.activeElement
      if (at === document.body || panel.current?.contains(at)) opener.current.focus()
      opener.current = null
    }
  }, [selectedJobId])

  const onKeyDown = (event: KeyboardEvent) => {
    // A field or a dialog inside the panel keeps its own Escape.
    const target = event.target as HTMLElement
    if (event.key !== 'Escape' || event.defaultPrevented) return
    if (target.closest('input, select, textarea, [role="dialog"], [data-user-input]')) return
    close()
  }

  return { opening, props: { ref: panel, onKeyDown } }
}
