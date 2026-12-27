import { cn } from '@/lib/utils'

/** Two views of one section: toggle buttons, the chosen one raised. */
export default function ViewSwitch<T extends string>(
  { views, value, onChange }: { views: { id: T; label: string }[]; value: T; onChange: (id: T) => void },
) {
  return (
    <div className="flex w-fit flex-wrap gap-1 rounded-md border border-border bg-muted/40 p-1">
      {views.map(({ id, label }) => (
        <button
          key={id}
          type="button"
          onClick={() => onChange(id)}
          aria-pressed={value === id}
          className={cn(
            'rounded px-4 py-1.5 text-sm transition-colors pointer-coarse:min-h-11 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
            value === id
              ? 'bg-background text-foreground font-medium shadow-sm'
              : 'text-muted-foreground hover:text-foreground',
          )}
        >
          {label}
        </button>
      ))}
    </div>
  )
}
