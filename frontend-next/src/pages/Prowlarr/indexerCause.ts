import type { TranslationKey } from '@/i18n'

export interface IndexerCause {
  title: TranslationKey
  advice: TranslationKey
  settings?: boolean
}

/** The messages of the indexer routes; the first that matches wins. */
const CAUSES: [RegExp, IndexerCause][] = [
  [/returned http 40[13]\b/i, { title: 'errIndexerKey', advice: 'errIndexerDo', settings: true }],
  [/unable to connect|timed out|returned http|contacting prowlarr/i, { title: 'errIndexerReach', advice: 'errIndexerDo', settings: true }],
  [/temporarily unavailable/i, { title: 'prowlarrSearchFailedTitle', advice: 'errRetryLater' }],
]

export function indexerCause(message: string): IndexerCause | null {
  return CAUSES.find(([pattern]) => pattern.test(message))?.[1] ?? null
}
