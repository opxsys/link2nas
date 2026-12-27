import type { ReactNode } from 'react'
import { AlertCircle, AlertTriangle, CheckCircle2, Info } from 'lucide-react'
import DismissButton from './DismissButton'
import { cn } from '@/lib/utils'

const TONES = {
  success: { Icon: CheckCircle2, cls: 'border-success/30 bg-success-soft text-success' },
  error: { Icon: AlertCircle, cls: 'border-destructive/30 bg-destructive-soft text-destructive' },
  warning: { Icon: AlertTriangle, cls: 'border-warning/30 bg-warning-soft text-warning' },
  info: { Icon: Info, cls: 'border-border bg-muted text-foreground' },
}

interface Props {
  tone: keyof typeof TONES
  text: ReactNode
  /** The server's own words, folded under the sentence. */
  detail?: string
  detailLabel?: string
  onDismiss?: () => void
  /** Buttons under the sentence: retry, copy… */
  children?: ReactNode
  className?: string
}

/** A message about what just happened: icon, sentence, and what can be done. */
export default function Notice({ tone, text, detail, detailLabel, onDismiss, children, className }: Props) {
  const { Icon, cls } = TONES[tone]
  return (
    <div
      role={tone === 'error' ? 'alert' : 'status'}
      className={cn('flex items-start gap-2.5 rounded-md border px-3 py-2.5 text-sm', cls, className)}
    >
      <Icon size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
      <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
        <div>{text}</div>
        {detail && (
          <details className="text-xs">
            <summary className="cursor-pointer py-1 pointer-coarse:py-3.5">{detailLabel}</summary>
            <p>{detail}</p>
          </details>
        )}
        {children && <div className="mt-2 flex flex-wrap items-center gap-2">{children}</div>}
      </div>
      {onDismiss && <DismissButton onClick={onDismiss} />}
    </div>
  )
}
