// Words for the codes the API returns, so that none shows up as it is.
import type { TranslationKey } from '@/i18n'

type Translate = (key: TranslationKey) => string

const SOURCES: Record<string, TranslationKey> = {
  magnet: 'sourceMagnet', torrent_file: 'sourceTorrent', direct_link: 'sourceDirect',
}

const DESTINATION_STATES: Record<string, TranslationKey> = {
  pending: 'statusFilterWaiting', queued: 'statusFilterQueued', downloading: 'statusFilterDownloading',
  sending: 'statusFilterSending', sent: 'statusFilterSent', completed: 'statusFilterCompleted',
  failed: 'statusFilterFailed', cancel_requested: 'statusFilterCancelRequested', cancelled: 'statusFilterCancelled',
}

/** A code not listed here is shown as the API wrote it. */
export function sourceLabel(code: string, t: Translate): string {
  return SOURCES[code] ? t(SOURCES[code]) : code
}

export function destinationStateLabel(code: string | null, t: Translate): string | null {
  if (!code) return null
  return DESTINATION_STATES[code] ? t(DESTINATION_STATES[code]) : code
}
