// Tells the server the user is there. Polling does not: only gestures keep a session alive.
import { useEffect } from 'react'
import { request } from '@/api/client'
import { TOKEN_KEY } from '@/lib/useAccountWatch'

export const REPORT_EVERY_MS = 60_000
const GESTURES = ['pointerdown', 'keydown', 'wheel', 'touchstart'] as const

let sentAt = -Infinity
let later: ReturnType<typeof setTimeout> | undefined

function send() {
  clearTimeout(later)
  later = undefined
  // No token: single-user mode, which has no session to keep.
  if (!localStorage.getItem(TOKEN_KEY)) return
  sentAt = Date.now()
  // A refused session is handled by the API client; a lost network by the next gesture.
  request('/api/v2/auth/activity', { method: 'POST' }).catch(() => {})
}

/** At most one request a minute; a gesture made in between is reported at its end. */
export function reportActivity() {
  const wait = sentAt + REPORT_EVERY_MS - Date.now()
  if (wait <= 0) send()
  else later ??= setTimeout(send, wait)
}

export function resetActivity() {
  clearTimeout(later)
  later = undefined
  sentAt = -Infinity
}

export function useActivityHeartbeat(signedIn: boolean) {
  useEffect(() => {
    if (!signedIn) return
    const options = { capture: true, passive: true }
    GESTURES.forEach((name) => window.addEventListener(name, reportActivity, options))
    return () => {
      GESTURES.forEach((name) => window.removeEventListener(name, reportActivity, options))
      resetActivity()
    }
  }, [signedIn])
}
