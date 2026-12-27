// Settings: one address per section, the list and the selector say the same, and
// the local space only shows for who has one.
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Settings from '@/pages/Settings'
import { resolveSection } from '@/pages/Settings/sections'
import { getMe } from '@/api/me'

vi.mock('@/api/me', () => ({ getMe: vi.fn() }))
vi.mock('@/pages/Settings/AccountSettings', () => ({ default: () => <p>account section</p> }))
vi.mock('@/pages/Settings/ProviderSettings', () => ({ default: () => <p>providers section</p> }))
vi.mock('@/pages/Settings/UserSpaceSettings', () => ({ default: () => <p>space section</p> }))

const account = (space: boolean) =>
  vi.mocked(getMe).mockResolvedValue({ id: 'u', preferred_language: 'en', can_use_local_space: space } as never)

function Where() {
  const location = useLocation()
  return <p data-testid="where">{location.pathname}{location.search}</p>
}
const open = (address: string) => render(
  <MemoryRouter initialEntries={[address]}><Settings /><Where /></MemoryRouter>,
)
const selector = () => screen.getByRole('combobox', { name: 'Section' }) as HTMLSelectElement

beforeEach(() => { localStorage.clear(); account(false) })
afterEach(cleanup)

describe('settings sections', () => {
  it('opens the account on the bare or an unknown address', () => {
    expect(resolveSection(null)).toBe('account')
    expect(resolveSection('nope')).toBe('account')
    open('/settings')
    expect(screen.getByText('account section')).toBeTruthy()
    expect(selector().value).toBe('account')
  })

  it('gives every section its own address, from the list and from the selector', () => {
    open('/settings?section=providers')
    expect(screen.getByText('providers section')).toBeTruthy()
    const current = screen.getAllByRole('link').filter((link) => link.getAttribute('aria-current') === 'page')
    expect(current.map((link) => link.getAttribute('href'))).toEqual(['/settings?section=providers'])
    fireEvent.change(selector(), { target: { value: 'account' } })
    expect(screen.getByTestId('where').textContent).toBe('/settings?section=account')
    expect(screen.getByText('account section')).toBeTruthy()
  })

  it('shows the local space to who has one', async () => {
    account(true)
    open('/settings?section=space')
    expect(await screen.findByText('space section')).toBeTruthy()
    expect(screen.getByRole('option', { name: 'My Space' })).toBeTruthy()
  })

  it('falls back to the account without the permission', async () => {
    open('/settings?section=space')
    expect(await screen.findByText('account section')).toBeTruthy()
    expect(screen.queryByText('space section')).toBeNull()
    expect(screen.queryByRole('option', { name: 'My Space' })).toBeNull()
  })
})
