import { useCallback, useRef, useState } from 'react'

export interface Room {
  /** The element is at least `min` pixels wide. */
  wide: boolean
  /** Height of the visible area it scrolls in; null when unknown. */
  height: number | null
}

/**
 * Follows the room a component really has, which changes with the menu as much
 * as with the window. Without ResizeObserver (tests) the room counts as wide.
 */
export function useRoom(min: number) {
  const [room, setRoom] = useState<Room>({ wide: true, height: null })
  const stop = useRef<() => void>()

  const ref = useCallback((element: HTMLElement | null) => {
    stop.current?.()
    stop.current = undefined
    if (!element || typeof ResizeObserver === 'undefined') return
    const area = element.closest('main')
    const measure = () => {
      const wide = element.clientWidth >= min
      // On a very short screen the area grows with its content: the window rules.
      const height = area ? Math.min(area.clientHeight, window.innerHeight) : null
      setRoom((last) => (last.wide === wide && last.height === height ? last : { wide, height }))
    }
    const observer = new ResizeObserver(measure)
    observer.observe(element)
    if (area) observer.observe(area)
    measure()
    stop.current = () => observer.disconnect()
  }, [min])

  return [ref, room] as const
}
