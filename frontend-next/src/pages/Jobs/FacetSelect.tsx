import { useI18n } from '@/i18n'
import type { JobFacet } from '@/api/jobs'

const SELECT = 'h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground focus:outline-none focus:ring-2 focus:ring-ring'

export interface FacetOption { value: string; label: string }

interface FacetSelectProps {
  value: string
  label: string
  all: string
  options: FacetOption[]
  /** Counts from the server; null until the first answer. */
  counts: JobFacet[] | null
  onChange: (value: string) => void
}

export default function FacetSelect({ value, label, all, options, counts, onChange }: FacetSelectProps) {
  const { lang } = useI18n()
  const byValue = new Map((counts ?? []).map((facet) => [facet.value, facet.count]))
  // The selected value stays visible even when nothing matches it any more.
  const shown = value && !options.some((o) => o.value === value) ? [...options, { value, label: value }] : options

  return (
    <select value={value} onChange={(e) => onChange(e.target.value)} className={SELECT} aria-label={label}>
      <option value="">{all}</option>
      {shown.map((option) => (
        <option key={option.value} value={option.value}>
          {counts ? `${option.label} (${(byValue.get(option.value) ?? 0).toLocaleString(lang)})` : option.label}
        </option>
      ))}
    </select>
  )
}
