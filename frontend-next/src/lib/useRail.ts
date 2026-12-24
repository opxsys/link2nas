import { useCallback, useState, useSyncExternalStore } from 'react'
import { getStoredRailChoices, storeRailChoices, type Band } from '@/lib/sidebar'

export const WIDE_SCREEN = '(min-width: 1280px)'
export const PHONE_SCREEN = '(max-width: 767.98px)'

function useMedia(query: string): boolean {
  const subscribe = useCallback((onChange: () => void) => {
    const media = window.matchMedia?.(query)
    media?.addEventListener('change', onChange)
    return () => media?.removeEventListener('change', onChange)
  }, [query])
  return useSyncExternalStore(subscribe, () => window.matchMedia?.(query).matches ?? false)
}

/**
 * The side menu follows the width: bar at the bottom on a phone, folded up to
 * 1280 px, open beyond. A manual choice only applies to the band it was made in.
 */
export function useRail(): { phone: boolean; open: boolean; toggle: () => void } {
  const phone = useMedia(PHONE_SCREEN)
  const band: Band = useMedia(WIDE_SCREEN) ? 'wide' : 'medium'
  const [choices, setChoices] = useState(getStoredRailChoices)
  const open = choices[band] ?? band === 'wide'

  function toggle() {
    const next = { ...choices, [band]: !open }
    storeRailChoices(next)
    setChoices(next)
  }

  return { phone, open, toggle }
}
