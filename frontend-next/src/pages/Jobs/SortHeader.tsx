import { ArrowDown, ArrowUp, ChevronsUpDown } from 'lucide-react'
import { cn } from '@/lib/utils'
import { TH } from './tableStyles'
import type { JobSort, SortOrder } from './jobsQuery'

interface SortHeaderProps {
  label: string
  column: JobSort
  /** Direction of the first click. */
  initial: SortOrder
  sort: JobSort
  order: SortOrder
  onSort: (sort: JobSort, order: SortOrder) => void
  className?: string
}

export default function SortHeader({ label, column, initial, sort, order, onSort, className }: SortHeaderProps) {
  const active = sort === column
  const Icon = !active ? ChevronsUpDown : order === 'asc' ? ArrowUp : ArrowDown
  return (
    <th
      role="columnheader"
      className={cn(TH, className)}
      aria-sort={active ? (order === 'asc' ? 'ascending' : 'descending') : undefined}
    >
      <button
        type="button"
        onClick={() => onSort(column, active ? (order === 'asc' ? 'desc' : 'asc') : initial)}
        className={cn(
          'inline-flex min-h-6 items-center gap-1 rounded-sm hover:text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring pointer-coarse:min-h-11 pointer-coarse:min-w-11',
          active && 'text-foreground',
        )}
      >
        {label}
        <Icon size={12} className={cn(!active && 'opacity-50')} aria-hidden="true" />
      </button>
    </th>
  )
}
