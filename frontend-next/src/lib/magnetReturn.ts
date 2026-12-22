// Preference: what the magnet page does after a successful submission.
// Stored per browser and per user; 'stay' is the default.
import type { PendingMagnet } from './magnet'

export type MagnetAfter = 'stay' | 'back'

const BACK_KEY = 'link2nas_magnet_return'

function usersGoingBack(): string[] {
  try {
    const list = JSON.parse(localStorage.getItem(BACK_KEY) ?? '[]')
    return Array.isArray(list) ? list : []
  } catch {
    return []
  }
}

export function getMagnetAfter(userId: string): MagnetAfter {
  return usersGoingBack().includes(userId) ? 'back' : 'stay'
}

export function setMagnetAfter(userId: string, after: MagnetAfter): void {
  const others = usersGoingBack().filter((id) => id !== userId)
  try {
    localStorage.setItem(BACK_KEY, JSON.stringify(after === 'back' ? [...others, userId] : others))
  } catch {
    /* storage unavailable: the default applies */
  }
}

/**
 * Going back is only safe when the previous history entry is the page where the
 * link was clicked: no sign-in step in between, and an entry to go back to.
 */
export function canGoBack(pending: PendingMagnet, userId: string): boolean {
  if (getMagnetAfter(userId) !== 'back' || pending.authDetour) return false
  // Interactive Cloudflare Access sign-in happens before the application loads.
  if (/^https:\/\/[^/]+\.cloudflareaccess\.com\//i.test(document.referrer)) return false
  return window.history.length > 1
}
