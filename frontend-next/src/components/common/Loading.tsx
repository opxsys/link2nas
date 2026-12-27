import { Loader2 } from 'lucide-react'

/** A section that is still being read. */
export default function Loading({ label }: { label: string }) {
  return (
    <div role="status" className="flex items-center gap-2 py-8 text-sm text-muted-foreground">
      <Loader2 size={18} className="animate-spin" aria-hidden="true" />
      {label}
    </div>
  )
}
