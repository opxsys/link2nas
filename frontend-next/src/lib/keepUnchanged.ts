// Keeps the previous references for what an answer did not change, so that
// React renders only what did.

type Record_ = Record<string, unknown>

const isRecord = (value: unknown): value is Record_ =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const idOf = (value: unknown) => (isRecord(value) ? value.id : undefined)

export function keepUnchanged<T>(previous: T | null | undefined, next: T): T {
  return share(previous, next) as T
}

function share(previous: unknown, next: unknown): unknown {
  if (Object.is(previous, next)) return next
  if (Array.isArray(previous) && Array.isArray(next)) {
    // Items are matched by id, so that a new row does not change the others.
    const byId = new Map(previous.filter((item) => idOf(item) !== undefined).map((item) => [idOf(item), item]))
    const result = next.map((item, i) => share(idOf(item) === undefined ? previous[i] : byId.get(idOf(item)), item))
    const same = result.length === previous.length && result.every((item, i) => item === previous[i])
    return same ? previous : result
  }
  if (isRecord(previous) && isRecord(next)) {
    const keys = Object.keys(next)
    let same = keys.length === Object.keys(previous).length
    const result: Record_ = {}
    for (const key of keys) {
      result[key] = share(previous[key], next[key])
      if (!(key in previous) || result[key] !== previous[key]) same = false
    }
    return same ? previous : result
  }
  return next
}
