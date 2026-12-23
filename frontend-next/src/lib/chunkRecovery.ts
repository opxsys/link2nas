// A page's file can be missing: after an update, an open tab still asks for the
// files of the previous build. Reloading fixes that, and only that.

const LAST_RELOAD = 'link2nas_chunk_reload'
/** Never reload by itself twice in this time, whatever the server says. */
export const RELOAD_QUIET_MS = 5 * 60_000

export class PageUnavailableError extends Error {
  constructor(readonly reason: unknown) {
    super('page unavailable')
    this.name = 'PageUnavailableError'
  }
}

const entryOf = (html: Document) => html.querySelector('script[type="module"][src]')?.getAttribute('src')

/** True when the server now serves another build than the one running here. */
export async function updatedOnServer(): Promise<boolean> {
  try {
    const response = await fetch('/', { cache: 'no-store' })
    if (!response.ok) return false
    const served = entryOf(new DOMParser().parseFromString(await response.text(), 'text/html'))
    return Boolean(served) && served !== entryOf(document)
  } catch {
    return false // no network: reloading would lose the application
  }
}

function mayReload(): boolean {
  try {
    if (Date.now() - Number(sessionStorage.getItem(LAST_RELOAD)) < RELOAD_QUIET_MS) return false
    sessionStorage.setItem(LAST_RELOAD, String(Date.now()))
    return true
  } catch {
    return false // nothing to remember it with: leave it to the user
  }
}

export async function loadPage<T>(load: () => Promise<T>, reload = () => window.location.reload()): Promise<T> {
  try {
    return await load()
  } catch (error) {
    if ((await updatedOnServer()) && mayReload()) {
      reload()
      return new Promise<T>(() => {}) // the document is going away
    }
    throw new PageUnavailableError(error)
  }
}
