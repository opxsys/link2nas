// The signed-in shell: which entries an account sees, how the side menu follows
// the width, the page titles, unknown addresses and the announcement banner.
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import App from '@/App'
import { storeToken } from '@/api/auth'
import { getPageTitle } from '@/lib/nav'
import { invalidateIntegrationSettings } from '@/lib/useIntegrationSettings'
import { invalidateMe } from '@/lib/useMe'
import { invalidateProwlarrSearchAvailable } from '@/lib/useProwlarrSearchAvailable'
import type { TranslationKey } from '@/i18n'

vi.mock('@/pages/Dashboard', () => ({ default: () => <p>dashboard page</p> }))

let me: Record<string, unknown>
let prowlarr: boolean
let announcements: Record<string, unknown>[]
let calls: string[]
let width: number

function answer(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

function fakeApi(input: RequestInfo | URL, init?: RequestInit) {
  const path = new URL(String(input), 'https://link2nas.test').pathname
  calls.push(`${init?.method ?? 'GET'} ${path}`)
  if (path === '/api/v2/me') return answer(me)
  if (path === '/api/v2/public/app-info') return answer({ app_name: 'Home NAS' })
  if (path === '/api/v2/me/integration-settings') return answer({ home_page: 'jobs' })
  if (path === '/api/v2/me/prowlarr') return answer({ search_available: prowlarr })
  if (path === '/api/v2/announcements' || path === '/api/v2/announcements/active') return answer(announcements)
  const marked = /\/announcements\/[^/]+\/(read|acknowledge)$/.exec(path)
  if (marked) {
    const field = marked[1] === 'read' ? 'read_at' : 'acknowledged_at'
    announcements = announcements.map((item) => ({ ...item, user_status: { ...(item.user_status as object), [field]: '2026-12-24T12:00:00Z' } }))
  }
  return answer({ ok: true })
}

beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function () { this.setAttribute('open', '') }
  HTMLDialogElement.prototype.close = function () { this.removeAttribute('open') }
})

beforeEach(() => {
  localStorage.clear()
  sessionStorage.clear()
  invalidateMe()
  invalidateIntegrationSettings()
  invalidateProwlarrSearchAvailable()
  storeToken('tok')
  me = { id: 'u1', email: 'u1@example.test', display_name: 'Camille', role: 'super_admin', preferred_language: 'fr', announcements_enabled: true, single_user_mode: false }
  prowlarr = true
  announcements = []
  calls = []
  width = 1440
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => fakeApi(input, init)))
  // Only the two width queries of the menu matter here.
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: query.includes('min-width: 1280px') ? width >= 1280 : query.includes('max-width: 767') ? width < 768 : false,
    addEventListener: () => {},
    removeEventListener: () => {},
  }))
})
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

function open(path = '/dashboard') {
  return render(<MemoryRouter initialEntries={[path]}><App /></MemoryRouter>)
}

const mainNav = () => screen.getByRole('navigation', { name: 'Navigation principale' })
const names = (root: HTMLElement) => within(root).getAllByRole('link').map((link) => link.textContent?.replace(/\d.*$/, ''))

async function openMenu() {
  fireEvent.click(within(mainNav()).getByRole('button', { name: /^Menu/ }))
  return screen.findByRole('navigation', { name: 'Autres rubriques' })
}

describe('menu entries', () => {
  it('keeps three entries in view and every other section behind "Menu"', async () => {
    open()
    await waitFor(() => expect(screen.getByRole('link', { name: 'Home NAS — Aller à l\'accueil' })).toBeDefined())
    expect(names(mainNav())).toEqual(['Accueil', 'Jobs', 'Paramètres'])
    const more = await openMenu()
    await waitFor(() => expect(names(more)).toEqual(['Prowlarr', 'Annonces', 'Mes notifications', 'Administration', 'État du système']))
  })

  it.each([
    ['a plain user', { role: 'user' }, true, ['Prowlarr', 'Annonces', 'Mes notifications']],
    ['single-user mode', { single_user_mode: true }, true, ['Prowlarr', 'Mes notifications', 'Administration', 'État du système']],
    ['announcements off and no Prowlarr', { role: 'user', announcements_enabled: false }, false, ['Mes notifications']],
  ])('follows the account and the integrations: %s', async (_case, account, search, expected) => {
    me = { ...me, ...account }
    prowlarr = search
    open()
    await screen.findAllByText('Camille')
    const more = await openMenu()
    await waitFor(() => expect(names(more)).toEqual(expected))
  })

  it('shows the unread count on "Menu" and marks it on the pages it holds', async () => {
    announcements = [{ id: 'a1', title: 'T', require_acknowledgement: false, show_as_banner: false, user_status: { read_at: null, acknowledged_at: null } }]
    open('/notifications')
    const button = await within(await screen.findByRole('navigation', { name: 'Navigation principale' }))
      .findByRole('button', { name: /1 annonces non lues/ })
    expect(button.getAttribute('aria-current')).toBe('true')
  })

  it('leads from the application name to the home page of the account', async () => {
    open()
    await waitFor(() => expect(screen.getByRole('link', { name: /^Home NAS/ }).getAttribute('href')).toBe('/jobs'))
  })
})

describe('side menu width', () => {
  const toggle = () => screen.queryByRole('button', { name: /la barre latérale$/ })

  it('is open on a wide screen, folded on a medium one, and remembers each choice apart', async () => {
    open()
    expect((await screen.findByRole('button', { name: 'Réduire la barre latérale' })).getAttribute('aria-expanded')).toBe('true')
    fireEvent.click(toggle()!)
    expect(toggle()!.getAttribute('aria-expanded')).toBe('false')
    expect(JSON.parse(localStorage.getItem('link2nas-sidebar')!)).toEqual({ wide: false })

    cleanup()
    width = 1024
    open()
    expect((await screen.findByRole('button', { name: 'Développer la barre latérale' })).getAttribute('aria-expanded')).toBe('false')
    fireEvent.click(toggle()!)
    expect(JSON.parse(localStorage.getItem('link2nas-sidebar')!)).toEqual({ wide: false, medium: true })
  })

  it('keeps the menu folded for someone who had folded it in beta.10', async () => {
    localStorage.setItem('link2nas-sidebar-collapsed', 'true')
    open()
    expect(await screen.findByRole('button', { name: 'Développer la barre latérale' })).toBeDefined()
  })

  it('becomes a bar after the content on a phone', async () => {
    width = 390
    open()
    const nav = await screen.findByRole('navigation', { name: 'Navigation principale' })
    expect(toggle()).toBeNull()
    expect(screen.getByRole('main').compareDocumentPosition(nav) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })
})

describe('account window', () => {
  it('offers the account page, the themes, the languages and sign-out', async () => {
    open()
    fireEvent.click((await screen.findByText('Camille')).closest('button')!)
    const dialog = screen.getByRole('dialog', { name: 'Camille' })
    for (const name of ['Mon compte', 'Auto', 'Clair', 'Sombre', 'Contraste élevé', 'Daltonien', 'English', 'Français', 'Déconnexion']) {
      expect(within(dialog).getByRole('button', { name })).toBeDefined()
    }
    await act(async () => { fireEvent.click(within(dialog).getByRole('button', { name: 'Sombre' })) })
    expect(document.documentElement.classList.contains('dark')).toBe(true)
    expect(calls).toContain('PATCH /api/v2/me')
    document.documentElement.classList.remove('dark')
  })

  it('has no sign-out in single-user mode', async () => {
    me = { ...me, single_user_mode: true }
    open()
    fireEvent.click((await screen.findByText('Camille')).closest('button')!)
    expect(within(screen.getByRole('dialog')).queryByRole('button', { name: 'Déconnexion' })).toBeNull()
  })
})

describe('page titles and unknown addresses', () => {
  const t = (key: TranslationKey) => key

  it.each([
    ['/jobs', 'navJobs'], ['/Jobs/', 'navJobs'], ['/jobs/new', 'navNewJob'], ['/magnet', 'App'], ['/', 'App'],
    ['/nope', 'notFoundTitle'], ['/jobs/12', 'notFoundTitle'],
  ])('names %s', (path, title) => {
    expect(getPageTitle(path, t, 'App')).toBe(title)
  })

  it('says that a page does not exist, with a way back', async () => {
    open('/nope/at/all')
    expect(await screen.findByRole('heading', { level: 1, name: 'Page introuvable' })).toBeDefined()
    expect(screen.getByRole('link', { name: 'Retour à l’accueil' }).getAttribute('href')).toBeDefined()
    await waitFor(() => expect(document.title).toBe('Page introuvable · Home NAS'))
  })
})

describe('announcement banner', () => {
  const banner = { id: 'b1', title: 'Coupure jeudi', body: 'Le NAS redémarre à 22 h.', severity: 'warning', show_as_banner: true, require_acknowledgement: false, user_status: { read_at: null, acknowledged_at: null } }

  it('takes one line, opens its message on demand and still marks it as read', async () => {
    announcements = [banner]
    open()
    const title = await screen.findByRole('button', { name: /Coupure jeudi$/, expanded: false })
    expect(screen.queryByText(banner.body)).toBeNull()
    fireEvent.click(title)
    expect(screen.getByText(banner.body)).toBeDefined()
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Marquer lu: Coupure jeudi' })) })
    expect(calls).toContain('POST /api/v2/announcements/b1/read')
    expect(screen.queryByText('Coupure jeudi')).toBeNull()
  })

  it('asks for an acknowledgement when the announcement requires one', async () => {
    announcements = [{ ...banner, require_acknowledgement: true }]
    open()
    const acknowledge = await screen.findByRole('button', { name: 'Accuser réception: Coupure jeudi' })
    expect(screen.queryByRole('button', { name: /^Marquer lu/ })).toBeNull()
    await act(async () => { fireEvent.click(acknowledge) })
    expect(calls).toContain('POST /api/v2/announcements/b1/acknowledge')
  })
})
