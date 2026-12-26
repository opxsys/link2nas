import {
  Timer,
  Clock,
  Play,
  CloudDownload,
  CircleCheck,
  CircleX,
  CircleMinus,
  Send,
  Link,
  CircleHelp,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { cn } from '@/lib/utils'
import type { JobStatus } from '@/lib/types'
import { useI18n } from '@/i18n'
import type { TranslationKey } from '@/i18n'

interface StatusConfig {
  labelKey: TranslationKey
  icon: LucideIcon
  className: string
}

// One tone per meaning; the icon and the words always go with the colour.
const TONES = {
  neutral: 'bg-muted text-muted-foreground',
  attention: 'bg-warning-soft text-warning',
  running: 'bg-progress-soft text-progress',
  done: 'bg-success-soft text-success',
  failed: 'bg-destructive-soft text-destructive',
  info: 'bg-primary-soft text-primary',
}

const STATUS_CONFIG: Partial<Record<JobStatus | string, StatusConfig>> = {
  created: {
    labelKey: 'statusFilterCreated',
    icon: Timer,
    className: TONES.neutral,
  },
  waiting: {
    labelKey: 'statusFilterWaiting',
    icon: Clock,
    className: TONES.attention,
  },
  queued: {
    labelKey: 'statusFilterQueued',
    icon: Clock,
    className: TONES.attention,
  },
  starting: {
    labelKey: 'statusFilterStarting',
    icon: Play,
    className: TONES.running,
  },
  running: {
    labelKey: 'statusFilterRunning',
    icon: Play,
    className: TONES.running,
  },
  downloading: {
    labelKey: 'statusFilterDownloading',
    icon: CloudDownload,
    className: TONES.running,
  },
  downloaded: {
    labelKey: 'statusFilterDownloaded',
    icon: CloudDownload,
    className: TONES.running,
  },
  waiting_files_selection: {
    labelKey: 'statusFilterWaitingFiles',
    icon: Clock,
    className: TONES.attention,
  },
  partially_ready: {
    labelKey: 'statusFilterPartiallyReady',
    icon: CircleCheck,
    className: TONES.done,
  },
  ready: {
    labelKey: 'statusFilterReady',
    icon: CircleCheck,
    className: TONES.done,
  },
  completed: {
    labelKey: 'statusFilterCompleted',
    icon: CircleCheck,
    className: TONES.done,
  },
  failed: {
    labelKey: 'statusFilterFailed',
    icon: CircleX,
    className: TONES.failed,
  },
  provider_error: {
    labelKey: 'statusFilterProviderError',
    icon: CircleX,
    className: TONES.failed,
  },
  destination_error: {
    labelKey: 'statusFilterDestinationError',
    icon: CircleX,
    className: TONES.failed,
  },
  cancelled: {
    labelKey: 'statusFilterCancelled',
    icon: CircleMinus,
    className: TONES.neutral,
  },
  cancel_requested: {
    labelKey: 'statusFilterCancelRequested',
    icon: CircleMinus,
    className: TONES.neutral,
  },
  sending: {
    labelKey: 'statusFilterSending',
    icon: Send,
    className: TONES.running,
  },
  sent: {
    labelKey: 'statusFilterSent',
    icon: Send,
    className: TONES.done,
  },
  links_only: {
    labelKey: 'statusFilterLinksOnly',
    icon: Link,
    className: TONES.info,
  },
}

/** The translation key of a status the interface knows. */
export function statusLabelKey(status: string): TranslationKey | undefined {
  return STATUS_CONFIG[status]?.labelKey
}

function toReadableLabel(value: string): string {
  return value
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .toLowerCase()
    .replace(/^\w/, (char) => char.toUpperCase())
}

interface StatusBadgeProps {
  status: JobStatus | string | null | undefined
  className?: string
}

export default function StatusBadge({ status, className }: StatusBadgeProps) {
  const { t } = useI18n()
  const normalizedStatus = String(status ?? '').trim().toLowerCase()
  const knownConfig = normalizedStatus ? STATUS_CONFIG[normalizedStatus] : undefined

  const label = knownConfig
    ? t(knownConfig.labelKey)
    : normalizedStatus
      ? toReadableLabel(normalizedStatus)
      : t('statusUnknown')
  const Icon = knownConfig?.icon ?? CircleHelp
  const badgeClass = knownConfig?.className ?? TONES.neutral

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium',
        badgeClass,
        className,
      )}
      title={normalizedStatus || 'unknown'}
    >
      <Icon size={12} aria-hidden="true" />
      <span className="sr-only">{t('labelStatus')}: </span>
      {label}
    </span>
  )
}
