import { ChevronDown, ChevronUp } from 'lucide-react'
import { FIELD } from '@/components/ui/field'
import { useI18n, type TranslationKey } from '@/i18n'
import { cn } from '@/lib/utils'
import ProwlarrPaginationBar from './ProwlarrPaginationBar'
import ProwlarrResultRow from './ProwlarrResultRow'
import { useProwlarrAdd } from './useProwlarrAdd'
import type { ProwlarrSearchResult } from '@/api/prowlarr'
import type { SortDir, SortField, SortState } from './prowlarr.types'
import './prowlarr.css'

interface Props {
  results: ProwlarrSearchResult[]
  sort: SortState
  onSort: (field: SortField) => void
  onSortChange: (sort: SortState) => void
  page: number
  pageSize: number
  hasNext: boolean
  totalFiltered?: number
  onPageChange: (page: number) => void
  onPageSizeChange: (size: number) => void
  searching?: boolean
}

const COLUMNS: [SortField, TranslationKey, string][] = [
  ['title', 'prowlarrResultTitle', 'col-title'],
  ['size', 'prowlarrResultSize', 'col-size'],
  ['seeders', 'prowlarrResultSeeders', 'col-seeders'],
  ['age', 'prowlarrResultAge', 'col-age'],
  ['indexer', 'prowlarrResultIndexer', 'col-indexer'],
]

export default function ProwlarrResultList({
  results, sort, onSort, onSortChange,
  page, pageSize, hasNext, totalFiltered,
  onPageChange, onPageSizeChange,
  searching,
}: Props) {
  const { t } = useI18n()
  const { outcomes, add } = useProwlarrAdd()

  if (results.length === 0) {
    return <p role="status" className="py-8 text-center text-sm text-muted-foreground">{t('prowlarrNoResults')}</p>
  }

  // "Age, descending" would read backwards: it says newest or oldest instead.
  const order = (field: SortField, dir: SortDir): TranslationKey => {
    if (field === 'age') return dir === 'desc' ? 'prowlarrNewest' : 'prowlarrOldest'
    return dir === 'desc' ? 'sortDesc' : 'sortAsc'
  }

  return (
    <div className="prowlarr-results overflow-hidden rounded-lg border border-border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 bg-muted px-3 py-1.5">
        <p className="text-xs text-muted-foreground" aria-live="polite">
          {totalFiltered != null && results.length < totalFiltered
            ? `${results.length} ${t('prowlarrResultsOf')} ${totalFiltered} ${t('prowlarrResultsCount')}`
            : `${totalFiltered ?? results.length} ${t('prowlarrResultsCount')}`}
        </p>
        <select
          aria-label={t('sortBy')}
          className={cn(FIELD, 'results-sort w-auto max-w-full')}
          value={`${sort.field}:${sort.dir}`}
          onChange={(event) => {
            const [field, dir] = event.target.value.split(':') as [SortField, SortDir]
            onSortChange({ field, dir })
          }}
        >
          {COLUMNS.flatMap(([field, label]) => (['desc', 'asc'] as const).map((dir) => (
            <option key={`${field}:${dir}`} value={`${field}:${dir}`}>{t(label)} ({t(order(field, dir))})</option>
          )))}
        </select>
      </div>

      <table className="results-table">
        <thead>
          <tr className="border-t border-border bg-muted text-xs text-muted-foreground">
            {COLUMNS.map(([field, label, column]) => {
              const active = sort.field === field
              const Icon = active && sort.dir === 'asc' ? ChevronUp : ChevronDown
              return (
                <th key={field} className={column} aria-sort={active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : undefined}>
                  <button
                    type="button"
                    onClick={() => onSort(field)}
                    className="inline-flex items-center gap-1 rounded font-semibold hover:text-foreground focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring pointer-coarse:min-h-11 pointer-coarse:min-w-11"
                  >
                    {t(label)}
                    <Icon size={11} aria-hidden="true" className={active ? 'text-primary' : 'opacity-50'} />
                  </button>
                </th>
              )
            })}
            <th className="col-add font-semibold">{t('prowlarrResultAdd')}</th>
          </tr>
        </thead>
        <tbody>
          {results.map((result) => (
            <ProwlarrResultRow
              key={result.result_id}
              result={result}
              outcome={outcomes.get(result.result_id)}
              onAdd={() => void add(result)}
            />
          ))}
        </tbody>
      </table>

      <ProwlarrPaginationBar
        page={page}
        pageSize={pageSize}
        hasNext={hasNext}
        totalFiltered={totalFiltered}
        onPageChange={onPageChange}
        onPageSizeChange={onPageSizeChange}
        disabled={searching}
      />
    </div>
  )
}
