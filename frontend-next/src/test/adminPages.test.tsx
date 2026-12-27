// Administration families, the one date format and the shipped tagline
// (findings F12, F23, F24).
import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { en } from '@/i18n/en'
import { fr } from '@/i18n/fr'
import LoginPage from '@/pages/Auth/LoginPage'
import { setAuthLang } from '@/i18n'
import { FAMILIES } from '@/pages/Admin/admin.sections'
import { useAppInfo } from '@/lib/useAppInfo'

vi.mock('@/lib/useAppInfo', () => ({ useAppInfo: vi.fn() }))
vi.mock('@/api/auth', () => ({
  getSetupStatus: vi.fn().mockResolvedValue({ setup_required: false, single_user_mode: false }),
  getStoredToken: () => null,
  storeToken: vi.fn(),
}))
vi.mock('@/pages/Auth/LoginForm', () => ({ default: () => <p>form</p> }))

afterEach(cleanup)

describe('administration sections', () => {
  const sections = FAMILIES.flatMap((family) => family.sections)

  it('sorts them into the overview and four families', () => {
    expect(FAMILIES.map((family) => family.labelKey)).toEqual(
      [undefined, 'adminGroupPeople', 'adminGroupAccess', 'adminGroupServices', 'adminGroupInstance'])
    expect(new Set(sections.map((section) => section.id)).size).toBe(sections.length)
    expect(sections).toHaveLength(15)
  })

  it.each([['en', en], ['fr', fr]] as const)('gives every %s entry a label of its own, unlike the pages of the menu', (_, words) => {
    const labels = sections.map((section) => words[section.labelKey])
    expect(new Set(labels).size).toBe(labels.length)
    for (const page of [words.navNotifications, words.navMaintenance, words.navSettings, words.navJobs]) {
      expect(labels).not.toContain(page)
    }
  })
})

describe('dates', () => {
  it('are formatted in one place', () => {
    const sources = import.meta.glob(['../**/*.{ts,tsx}', '!../test/**'], { query: '?raw', import: 'default', eager: true })
    const formatting = Object.entries(sources)
      .filter(([, code]) => /toLocaleDateString|toLocaleTimeString|DateTimeFormat|new Date\([^)]*\)\.toLocaleString/.test(code as string))
      .map(([path]) => path)
    expect(formatting).toEqual(['../lib/formatDate.ts'])
  })
})

describe('sign-in tagline', () => {
  const open = async (tagline: string) => {
    vi.mocked(useAppInfo).mockReturnValue({ appInfo: { app_name: 'Link2NAS', app_tagline: tagline } } as never)
    setAuthLang('fr')
    render(<MemoryRouter><LoginPage /></MemoryRouter>)
    await screen.findByText('form')
  }

  it('shows the shipped one in the visitor’s language', async () => {
    await open('Job management + debrid provider')
    expect(screen.getByText(fr.appTaglineFallback)).toBeTruthy()
    expect(screen.queryByText('Job management + debrid provider')).toBeNull()
  })

  it('leaves a custom one as written', async () => {
    await open('Le NAS de la famille')
    expect(screen.getByText('Le NAS de la famille')).toBeTruthy()
  })
})
