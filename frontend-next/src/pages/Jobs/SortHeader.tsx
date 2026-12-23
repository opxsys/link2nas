import { ArrowDown, ArrowUp, ChevronsUpDown } from 'lucide-react'
import { cn } from '@/lib/utils'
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
      className={cn('px-4 py-2.5 text-left text-xs font-medium text-muted-foreground', className)}
      aria-sort={active ? (order === 'asc' ? 'ascending' : 'descending') : undefined}
    >
      <button
        type="button"
        onClick={() => onSort(column, active ? (order === 'asc' ? 'desc' : 'asc') : initial)}
        className={cn(
          'inline-flex items-center gap-1 rounded-sm hover:text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring',
          active && 'text-foreground',
        )}
      >
        {label}
        <Icon size={12} className={cn(!active && 'opacity-40')} aria-hidden="true" />
      </button>
    </th>
  )
}
