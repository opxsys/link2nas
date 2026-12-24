/** Manual choice of an open or folded side menu, remembered per width band. */
export type Band = 'wide' | 'medium'

const KEY = 'link2nas-sidebar'
/** Written by beta.10 and earlier: "true" meant folded on a desktop screen. */
const LEGACY_KEY = 'link2nas-sidebar-collapsed'

export function getStoredRailChoices(): Partial<Record<Band, boolean>> {
  try {
    const stored = localStorage.getItem(KEY)
    if (stored) return JSON.parse(stored) as Partial<Record<Band, boolean>>
    return localStorage.getItem(LEGACY_KEY) === 'true' ? { wide: false } : {}
  } catch {
    return {}
  }
}

export function storeRailChoices(choices: Partial<Record<Band, boolean>>): void {
  try {
    localStorage.setItem(KEY, JSON.stringify(choices))
  } catch {
    // localStorage unavailable
  }
}
