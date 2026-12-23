// Parsing, pending state and browser registration for the magnet: protocol handler.
// A magnet link and the handler key must never be logged.

const PENDING_KEY = 'link2nas_magnet_pending'
const HANDLER_KEY = 'link2nas_magnet_key'
const OWNERS_KEY = 'link2nas_magnet_owners'
const LAST_USER_KEY = 'link2nas_magnet_last_user'

export const MAGNET_PATH = '/magnet'
export const PENDING_TTL_MS = 10 * 60 * 1000
const MAX_MAGNET_LENGTH = 8192

export interface PendingMagnet {
  /** null when the received link is not a valid single magnet */
  magnet: string | null
  /** the link carried the key of this browser's registered handler */
  trusted: boolean
  /** user last authenticated in this browser when the link arrived */
  expectedUserId: string | null
  capturedAt: number
  /** a creation request was sent and its outcome is not known */
  submitted: boolean
  /** already shown on the magnet page: no automatic redirect to it anymore */
  presented: boolean
  /** a sign-in or password step happened: the history no longer leads to the source page */
  authDetour?: boolean
}

// ── Validation ─────────────────────────────────────────────────────────────

const BTIH = /^urn:btih:([0-9a-f]{40}|[a-z2-7]{32})$/i
const BTMH = /^urn:btmh:1220[0-9a-f]{64}$/i

export function isValidMagnet(value: string): boolean {
  if (value.length > MAX_MAGNET_LENGTH || !value.startsWith('magnet:?')) return false
  // Whitespace would let the bulk endpoint read several sources from one link.
  // eslint-disable-next-line no-control-regex
  if (/[\s\u0000-\u001f\u007f]/.test(value)) return false
  return value
    .slice('magnet:?'.length)
    .split('&')
    .some((part) => {
      const [name, ...rest] = part.split('=')
      if (!/^xt(\.\d+)?$/.test(name)) return false
      const hash = rest.join('=').replace(/%3a/gi, ':')
      return BTIH.test(hash) || BTMH.test(hash)
    })
}

export function magnetDisplayName(magnet: string): string | null {
  const match = /[?&]dn=([^&]*)/.exec(magnet)
  if (!match) return null
  try {
    return decodeURIComponent(match[1].replace(/\+/g, ' ')).slice(0, 200) || null
  } catch {
    return null
  }
}

// ── Storage helpers ────────────────────────────────────────────────────────

function read(storage: () => Storage, key: string): string | null {
  try { return storage().getItem(key) } catch { return null }
}

function write(storage: () => Storage, key: string, value: string | null): void {
  try {
    if (value === null) storage().removeItem(key)
    else storage().setItem(key, value)
  } catch {
    /* storage unavailable */
  }
}

const local = () => window.localStorage
const session = () => window.sessionStorage

// ── Pending link ───────────────────────────────────────────────────────────

export function getPendingMagnet(now = Date.now()): PendingMagnet | null {
  const raw = read(session, PENDING_KEY)
  if (!raw) return null
  try {
    const pending = JSON.parse(raw) as PendingMagnet
    if (now - pending.capturedAt <= PENDING_TTL_MS) return pending
  } catch {
    /* corrupted entry */
  }
  clearPendingMagnet()
  return null
}

export function savePendingMagnet(pending: PendingMagnet): void {
  write(session, PENDING_KEY, JSON.stringify(pending))
}

export function clearPendingMagnet(): void {
  write(session, PENDING_KEY, null)
}

/** Fragment format: k=<key>&u=<percent-encoded magnet> */
export function parseMagnetFragment(hash: string): { key: string; magnet: string | null } {
  const match = /^#k=([^&]*)&u=(.*)$/s.exec(hash)
  if (!match) return { key: '', magnet: null }
  try {
    const magnet = decodeURIComponent(match[2])
    return { key: match[1], magnet: isValidMagnet(magnet) ? magnet : null }
  } catch {
    return { key: match[1], magnet: null }
  }
}

/**
 * Runs before React renders: moves the link from the URL fragment to
 * sessionStorage so that it survives authentication and leaves the address bar.
 */
export function captureMagnetFromLocation(now = Date.now()): boolean {
  const { pathname, hash } = window.location
  if (pathname !== MAGNET_PATH || !hash) return false

  const { key, magnet } = parseMagnetFragment(hash)
  const storedKey = read(local, HANDLER_KEY)
  savePendingMagnet({
    magnet,
    trusted: !!storedKey && key === storedKey,
    expectedUserId: read(local, LAST_USER_KEY),
    capturedAt: now,
    submitted: false,
    presented: false,
  })
  window.history.replaceState(null, '', MAGNET_PATH)
  return true
}

export function markAuthDetour(): void {
  const pending = getPendingMagnet()
  if (pending) savePendingMagnet({ ...pending, authDetour: true })
}

// ── Identity and activation ────────────────────────────────────────────────

export function rememberUser(userId: string): void {
  write(local, LAST_USER_KEY, userId)
}

function owners(): string[] {
  try {
    const list = JSON.parse(read(local, OWNERS_KEY) ?? '[]')
    return Array.isArray(list) ? list.filter((id): id is string => typeof id === 'string') : []
  } catch {
    return []
  }
}

export function isActivatedFor(userId: string): boolean {
  return owners().includes(userId)
}

/** Automatic submission needs our handler, an activation and an unchanged identity. */
export function canAutoSubmit(pending: PendingMagnet, userId: string): boolean {
  return pending.trusted && pending.expectedUserId === userId && isActivatedFor(userId)
}

export type HandlerSupport = 'supported' | 'insecure' | 'unsupported'

export function handlerSupport(): HandlerSupport {
  if (!window.isSecureContext) return 'insecure'
  return typeof navigator.registerProtocolHandler === 'function' ? 'supported' : 'unsupported'
}

function handlerKey(): string {
  let key = read(local, HANDLER_KEY)
  if (!key) {
    const bytes = crypto.getRandomValues(new Uint8Array(24))
    key = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
    write(local, HANDLER_KEY, key)
  }
  return key
}

function handlerUrl(): string {
  return `${window.location.origin}${MAGNET_PATH}#k=${handlerKey()}&u=%s`
}

export function activateMagnetHandler(userId: string): void {
  navigator.registerProtocolHandler('magnet', handlerUrl())
  write(local, OWNERS_KEY, JSON.stringify([...new Set([...owners(), userId])]))
  rememberUser(userId)
}

/**
 * Removes the registration for this browser. Returns false when the browser
 * cannot unregister from a page (Firefox): the user must do it in its settings.
 * The key is kept so that a later activation reuses the same handler URL.
 */
export function deactivateMagnetHandler(): boolean {
  write(local, OWNERS_KEY, null)
  const nav = navigator as Navigator & { unregisterProtocolHandler?: (s: string, u: string) => void }
  if (typeof nav.unregisterProtocolHandler !== 'function') return false
  try {
    nav.unregisterProtocolHandler('magnet', handlerUrl())
    return true
  } catch {
    return false
  }
}
