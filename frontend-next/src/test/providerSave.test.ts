import { describe, expect, it, vi } from 'vitest'
import { saveProviderConfig, updateProviderConfig, type ProviderConfig } from '@/api/provider-configs'
import { request } from '@/api/client'

vi.mock('@/api/client', () => ({ request: vi.fn(async () => ({})) }))

const config = {
  id: 'p1', provider_type: 'realdebrid', name: 'Maison', account_expires_at: '2027-01-31T00:00:00+00:00',
} as ProviderConfig

const sent = () => JSON.parse(String(vi.mocked(request).mock.lastCall?.[1]?.body))

// The server saves a whole profile from each call: a field left out is reset.
describe('saving a provider profile', () => {
  it('keeps the name and the expiry date when it is switched or made default', async () => {
    for (const change of [{ is_enabled: false }, { is_default: true }]) {
      await updateProviderConfig(config, change)
      expect(sent()).toEqual({
        provider_config_id: 'p1', provider_type: 'realdebrid', name: 'Maison',
        account_expires_at: config.account_expires_at, ...change,
      })
    }
  })

  it('sends the expiry date of an edited profile, and none when there is none', async () => {
    const form = { provider_config_id: 'p1', provider_type: 'realdebrid', name: 'Maison', is_enabled: true, is_default: false }
    await saveProviderConfig({ ...form, account_expires_at: config.account_expires_at })
    expect(sent().account_expires_at).toBe(config.account_expires_at)
    await saveProviderConfig({ ...form, account_expires_at: null })
    expect(sent()).not.toHaveProperty('account_expires_at')
  })
})
