import { reportActivity } from '@/lib/sessionActivity'
// Single-shot creation of a job from the pending magnet link.
import { createBulkJobs } from '@/api/jobs'
import { ApiError } from '@/api/client'
import { clearPendingMagnet, savePendingMagnet, type PendingMagnet } from './magnet'

export type SubmitOutcome =
  | { kind: 'created' | 'reused' | 'job-failed'; jobId: string; inactive?: true }
  /** the server refused the request: nothing was created */
  | { kind: 'rejected'; message: string }
  /** the session expired: the link is kept and resumed after sign-in */
  | { kind: 'auth' }
  /** no reliable answer: the job may or may not exist, never resend */
  | { kind: 'unknown' }

const LOCK_NAME = 'link2nas-magnet'
const CLAIM_PREFIX = 'link2nas_magnet_claim_'
const CLAIM_TTL_MS = 2 * 60 * 1000
const CLAIM_SETTLE_MS = 60
const REFUSED = new Set([400, 403, 404, 409, 422, 429])

let inFlight: Promise<SubmitOutcome> | null = null

/** Short fingerprint so that the link itself is not written to localStorage. */
function fingerprint(value: string): string {
  let hash = 0x811c9dc5
  for (let i = 0; i < value.length; i++) {
    hash = Math.imul(hash ^ value.charCodeAt(i), 0x01000193)
  }
  return (hash >>> 0).toString(16)
}

async function send(pending: PendingMagnet, magnet: string): Promise<SubmitOutcome> {
  // Persisted before the request: a reload must not send it again.
  savePendingMagnet({ ...pending, submitted: true })
  try {
    const result = await createBulkJobs({
      source_value: magnet,
      auto_start: true,
      send_to_destination: true,
    })
    const item = result?.jobs?.[0]
    if (!item) return { kind: 'unknown' }
    clearPendingMagnet()
    const jobId = item.job.id
    if (item.error) return { kind: 'job-failed', jobId }
    if (!item.reused) return { kind: 'created', jobId }
    // An existing failed or cancelled job is not restarted: the user must see it.
    return ['failed', 'cancelled'].includes(item.job.status)
      ? { kind: 'reused', jobId, inactive: true }
      : { kind: 'reused', jobId }
  } catch (err) {
    const status = err instanceof ApiError ? err.status : 0
    if (status === 401) {
      savePendingMagnet({ ...pending, submitted: false, presented: false, authDetour: true })
      return { kind: 'auth' }
    }
    if (REFUSED.has(status)) {
      clearPendingMagnet()
      return { kind: 'rejected', message: (err as ApiError).message }
    }
    return { kind: 'unknown' }
  }
}

/**
 * Fallback without Web Locks: claim the link in localStorage, wait, then check
 * that no other tab replaced the claim. The claim expires after CLAIM_TTL_MS.
 */
async function sendWithClaim(pending: PendingMagnet, magnet: string): Promise<SubmitOutcome> {
  const key = CLAIM_PREFIX + fingerprint(magnet)
  const token = `${Date.now()}:${Math.random().toString(36).slice(2)}`
  try {
    const held = Number(localStorage.getItem(key)?.split(':')[0] ?? 0)
    if (Date.now() - held < CLAIM_TTL_MS) return { kind: 'unknown' }
    localStorage.setItem(key, token)
    await new Promise((resolve) => setTimeout(resolve, CLAIM_SETTLE_MS))
    if (localStorage.getItem(key) !== token) return { kind: 'unknown' }
  } catch {
    // Storage unavailable: the sessionStorage flag still protects this tab.
  }
  try {
    return await send(pending, magnet)
  } finally {
    try { localStorage.removeItem(key) } catch { /* ignore */ }
  }
}

/** Concurrent callers (re-renders, StrictMode) share one request. */
export function submitPendingMagnet(pending: PendingMagnet): Promise<SubmitOutcome> {
  // A magnet link sent to the app is something the user did.
  reportActivity()
  if (inFlight) return inFlight
  const magnet = pending.magnet
  if (!magnet || pending.submitted) return Promise.resolve({ kind: 'unknown' })

  const run: Promise<SubmitOutcome> = navigator.locks
    // Queues behind other tabs; the backend then reports the job as reused.
    ? navigator.locks.request(LOCK_NAME, () => send(pending, magnet)).then((outcome) => outcome)
    : sendWithClaim(pending, magnet)

  inFlight = run.finally(() => { inFlight = null })
  return inFlight
}
