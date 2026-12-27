import { CheckCircle2, HelpCircle, TriangleAlert, XCircle } from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { cn } from '@/lib/utils'
import type { HealthStatus } from '@/lib/types'

interface ServiceStatusCardProps {
  name: string
  icon: LucideIcon
  status: HealthStatus
  statusLabel: string
  detail?: string
}

const STATE: Record<HealthStatus, { Icon: LucideIcon; cls: string }> = {
  ok: { Icon: CheckCircle2, cls: 'text-success' },
  warning: { Icon: TriangleAlert, cls: 'text-warning' },
  error: { Icon: XCircle, cls: 'text-destructive' },
  unknown: { Icon: HelpCircle, cls: 'text-muted-foreground' },
}

/** One service: its name, its state under it, and what it is. Nothing sits side by side that could collide. */
export default function ServiceStatusCard({ name, icon: Icon, status, statusLabel, detail }: ServiceStatusCardProps) {
  const state = STATE[status]
  return (
    <div className="flex items-start gap-3 rounded-lg border border-border bg-card p-3">
      <Icon size={18} aria-hidden="true" className="mt-0.5 shrink-0 text-muted-foreground" />
      <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
        <p className="text-sm font-semibold text-foreground">{name}</p>
        <p className={cn('flex items-center gap-1.5 text-sm font-medium', state.cls)}>
          <state.Icon size={14} aria-hidden="true" className="shrink-0" />
          {statusLabel}
        </p>
        {detail && <p className="text-xs text-muted-foreground">{detail}</p>}
      </div>
    </div>
  )
}
