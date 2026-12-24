// The list's filters, sort and page, as written in the URL and sent to the API.

export const PAGE_SIZES = [25, 50, 100, 200] as const
export const DEFAULT_PAGE_SIZE = 50
export const SORTS = ['created_at', 'updated_at', 'name', 'size', 'status'] as const

export type JobSort = (typeof SORTS)[number]
export type SortOrder = 'asc' | 'desc'

export interface JobsFilters {
  q: string
  status: string
  provider: string
  destination: string
}

export interface JobsQuery extends JobsFilters {
  sort: JobSort
  order: SortOrder
  page: number
  perPage: number
}

export const NO_FILTERS: JobsFilters = { q: '', status: '', provider: '', destination: '' }

const MAX_TEXT = 500
const MAX_PAGE = 1_000_000_000

export function parsePageSize(value: string | null): number | null {
  return PAGE_SIZES.find((size) => String(size) === value) ?? null
}

/** Reads the URL; anything the API would refuse falls back to its default. */
export function parseQuery(params: URLSearchParams, defaultPageSize: number): JobsQuery {
  const text = (name: string) => (params.get(name) ?? '').replace(/\0/g, '').slice(0, MAX_TEXT)
  const page = Number(params.get('page') ?? 1)
  return {
    q: text('q'),
    status: text('status'),
    provider: text('provider'),
    destination: text('destination'),
    sort: SORTS.find((sort) => sort === params.get('sort')) ?? 'created_at',
    order: params.get('order') === 'asc' ? 'asc' : 'desc',
    page: Number.isInteger(page) && page >= 1 && page <= MAX_PAGE ? page : 1,
    perPage: parsePageSize(params.get('per_page')) ?? defaultPageSize,
  }
}

/** Only what differs from the defaults, so that /jobs stays /jobs. */
export function toSearchParams(query: JobsQuery): URLSearchParams {
  const params = new URLSearchParams()
  for (const name of ['q', 'status', 'provider', 'destination'] as const) {
    if (query[name]) params.set(name, query[name])
  }
  if (query.sort !== 'created_at') params.set('sort', query.sort)
  if (query.order !== 'desc') params.set('order', query.order)
  if (query.page !== 1) params.set('page', String(query.page))
  if (query.perPage !== DEFAULT_PAGE_SIZE) params.set('per_page', String(query.perPage))
  return params
}

/** The query string of GET /api/v2/jobs/page: everything explicit. */
export function toApiQuery(query: JobsQuery): string {
  const params = toSearchParams(query)
  params.set('page', String(query.page))
  params.set('per_page', String(query.perPage))
  return params.toString()
}

export function hasFilters(query: JobsFilters): boolean {
  return Boolean(query.q.trim() || query.status || query.provider || query.destination)
}
