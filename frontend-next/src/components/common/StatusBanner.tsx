import type { ReactNode } from 'react'
import { CheckCircle2, XCircle } from 'lucide-react'
import DismissButton from './DismissButton'

export interface StatusBannerProps {
  color: 'green' | 'red'
  message: ReactNode
  onDismiss: () => void
}

export default function StatusBanner({ color, message, onDismiss }: StatusBannerProps) {
  const Icon = color === 'green' ? CheckCircle2 : XCircle
  const cls =
    color === 'green'
      ? 'border-success/30 bg-success-soft text-success'
      : 'border-destructive/30 bg-destructive-soft text-destructive'
  return (
    <div className={`flex items-center gap-2 rounded-md border px-3 py-2.5 text-sm ${cls}`}>
      <Icon size={15} className="shrink-0" aria-hidden="true" />
      <div className="min-w-0 flex-1">{message}</div>
      <DismissButton onClick={onDismiss} />
    </div>
  )
}
