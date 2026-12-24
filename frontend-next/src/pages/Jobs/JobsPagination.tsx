import { ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'
import { PAGE_SIZES } from './jobsQuery'
import type { JobPage } from '@/api/jobs'

interface JobsPaginationProps {
  data: JobPage
  onPage: (page: number) => void
  onPageSize: (size: number) => void
}

export default function JobsPagination({ data, onPage, onPageSize }: JobsPaginationProps) {
  const { t, lang } = useI18n()
  const { page, pages, per_page: perPage, total, items } = data
  const number = (value: number) => value.toLocaleString(lang)
  const first = items.length ? (page - 1) * perPage + 1 : 0
  const range = t('jobsRange')
    .replace('{from}', number(first))
    .replace('{to}', number(items.length ? first + items.length - 1 : 0))
    .replace('{total}', number(total))

  const buttons = [
    { label: t('firstPage'), Icon: ChevronsLeft, target: 1, disabled: page <= 1 },
    { label: t('previousPage'), Icon: ChevronLeft, target: page - 1, disabled: page <= 1 },
    { label: t('nextPage'), Icon: ChevronRight, target: page + 1, disabled: page >= pages },
    { label: t('lastPage'), Icon: ChevronsRight, target: pages, disabled: page >= pages },
  ]

  return (
    <nav
      aria-label={t('jobsPagination')}
      className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-t border-border px-4 py-2.5 text-xs text-muted-foreground"
    >
      <span role="status">{range} {total !== 1 ? t('jobs') : t('job')}</span>
      <label className="flex items-center gap-2">
        {t('perPage')}
        <select
          value={perPage}
          onChange={(e) => onPageSize(Number(e.target.value))}
          className="h-8 rounded-md border border-input bg-card px-2 text-xs text-foreground focus:outline-none focus:ring-2 focus:ring-ring pointer-coarse:min-h-11"
        >
          {PAGE_SIZES.map((size) => <option key={size} value={size}>{size}</option>)}
        </select>
      </label>
      <div className="flex items-center gap-1">
        {buttons.map(({ label, Icon, target, disabled }, index) => (
          <span key={label} className="contents">
            {index === 2 && (
              <span className="px-2">{t('pageOf').replace('{page}', number(page)).replace('{pages}', number(pages))}</span>
            )}
            <Button variant="outline" size="icon" className="h-8 w-8" disabled={disabled}
              onClick={() => onPage(target)} aria-label={label} title={label}>
              <Icon size={14} aria-hidden="true" />
            </Button>
          </span>
        ))}
      </div>
    </nav>
  )
}
