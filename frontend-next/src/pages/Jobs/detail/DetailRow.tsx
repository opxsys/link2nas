/** One label and its value; nothing when there is no value. */
export default function DetailRow({ label, value }: { label: string; value: React.ReactNode }) {
  if (!value && value !== 0) return null
  return (
    <div className="flex gap-3 text-sm">
      <span className="w-28 shrink-0 text-muted-foreground">{label}</span>
      <span className="min-w-0 flex-1 text-foreground [overflow-wrap:anywhere]">{value}</span>
    </div>
  )
}
