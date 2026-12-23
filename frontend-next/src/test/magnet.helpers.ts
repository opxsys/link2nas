export const HASH = 'a'.repeat(40)
export const MAGNET = `magnet:?xt=urn:btih:${HASH}&dn=Example+File&tr=udp%3A%2F%2Ftracker.example%3A80`

export function fragment(key: string, magnet = MAGNET): string {
  return `/magnet#k=${key}&u=${encodeURIComponent(magnet)}`
}
