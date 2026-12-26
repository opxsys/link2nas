// What the server says when a job cannot go through, turned into a cause and an
// action in the user's language. The server's own words stay available, folded.
import type { TranslationKey } from '@/i18n'

export interface ErrorHelp {
  /** What happened. */
  title: TranslationKey
  /** What to do about it. */
  advice: TranslationKey
  /** The settings page where it can be done, if one can. */
  settings?: 'providers' | 'destinations'
}

const provider = { settings: 'providers' } as const
const destination = { settings: 'destinations' } as const

/** Every message the job routes can return; the first that matches wins. */
const KNOWN: [RegExp, ErrorHelp][] = [
  [/provider authentication failed/i, { title: 'errKeyRefused', advice: 'errKeyRefusedDo', ...provider }],
  [/rejected this link or torrent/i, { title: 'errRejected', advice: 'errRejectedDo' }],
  [/provider temporarily unavailable/i, { title: 'errProviderBusy', advice: 'errRetryLater' }],
  [/provider returned no download url/i, { title: 'errNoUrl', advice: 'errRetryLater' }],
  [/^provider error/i, { title: 'errProviderSaid', advice: 'errProviderSaidDo', ...provider }],
  [/no default provider|provider config (not found|is disabled)|provider api key is missing|unknown provider/i,
    { title: 'errNoProvider', advice: 'errNoProviderDo', ...provider }],
  [/local space is not allowed/i, { title: 'errLocalSpace', advice: 'errLocalSpaceDo' }],
  [/permissions could not be checked/i, { title: 'errPermissions', advice: 'errRetryLater' }],
  [/account (is disabled|has expired)/i, { title: 'errAccount', advice: 'errAccountDo' }],
  [/destination authentication failed/i, { title: 'errDestKey', advice: 'errDestDoSettings', ...destination }],
  [/destination connection error|destination ssl/i, { title: 'errDestReach', advice: 'errDestDoSettings', ...destination }],
  [/destination folder|destination write access/i, { title: 'errDestFolder', advice: 'errDestDoSettings', ...destination }],
  [/destination temporarily unavailable/i, { title: 'errDestBusy', advice: 'errRetryLater' }],
  [/^destination error|unknown destination|invalid (nas|local destination) config|no default destination|destination config (not found|is disabled)/i,
    { title: 'errDestSetup', advice: 'errDestDoSettings', ...destination }],
  [/torrent file content is no longer available|fichier \.torrent manquant|nom de fichier vide/i,
    { title: 'errTorrentFile', advice: 'errTorrentFileDo' }],
  [/result not found or has expired/i, { title: 'errResultGone', advice: 'errResultGoneDo' }],
  [/no downloadable url/i, { title: 'errResultNoLink', advice: 'errResultNoLinkDo' }],
  [/source_value is required/i, { title: 'errEmpty', advice: 'errEmptyDo' }],
]

export function explainError(message: string | null | undefined): ErrorHelp | null {
  if (!message) return null
  return KNOWN.find(([pattern]) => pattern.test(message))?.[1] ?? null
}
