import type { JobStatus } from '@/lib/types'
import type { TranslationKey } from '@/i18n'

export function displayValue(value: string | number | null | undefined, fallback = '—'): string {
  if (value === null || value === undefined || value === '') return fallback
  return String(value)
}

export const JOB_STATUS_OPTIONS: { value: JobStatus; labelKey: TranslationKey }[] = [
  { value: 'created',     labelKey: 'statusFilterCreated'     },
  { value: 'waiting',     labelKey: 'statusFilterWaiting'     },
  { value: 'running',     labelKey: 'statusFilterRunning'     },
  { value: 'downloading', labelKey: 'statusFilterDownloading' },
  { value: 'ready',       labelKey: 'statusFilterReady'       },
  { value: 'completed',   labelKey: 'statusFilterCompleted'   },
  { value: 'failed',      labelKey: 'statusFilterFailed'      },
  { value: 'cancelled',   labelKey: 'statusFilterCancelled'   },
  { value: 'sending',     labelKey: 'statusFilterSending'     },
  { value: 'sent',        labelKey: 'statusFilterSent'        },
  { value: 'links_only',  labelKey: 'statusFilterLinksOnly'   },
]
