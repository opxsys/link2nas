import { cn } from '@/lib/utils'

export default function ProgressBar({ percent, label, colorClass }: { percent: number; label: string; colorClass?: string }) {
  const pct = Math.max(0, Math.min(100, percent))
  const color = colorClass ?? (pct >= 100 ? 'bg-success' : 'bg-progress')
  return (
    <div>
      <div className="mb-1 flex items-center justify-between gap-2 text-xs">
        <span className="text-muted-foreground">{label}</span>
        <span className="font-semibold text-foreground">{percent}%</span>
      </div>
      <div
        role="progressbar" aria-label={label} aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}
        className="h-1.5 w-full overflow-hidden rounded-full bg-muted"
      >
        <div className={cn('h-full rounded-full', color)} style={{ width: `${pct}%` }} />
      </div>
    </div>
  )
}
