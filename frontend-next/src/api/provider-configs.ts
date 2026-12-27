import { request } from './client'

export interface ProviderConfig {
  id: string
  user_id: string
  name: string
  provider_type: string
  provider_name: string  // v2 compat alias for provider_type
  is_enabled: boolean
  is_default: boolean
  has_api_key: boolean
  account_expires_at: string | null
  created_at: string
  updated_at: string
}

export function listProviderConfigs(): Promise<ProviderConfig[]> {
  return request<ProviderConfig[]>('/api/v2/providers')
}

export function saveProviderConfig(payload: {
  provider_config_id?: string  // omit for create
  provider_type: string
  name: string
  api_key?: string             // required for create; omit to preserve existing key on edit
  is_enabled: boolean
  is_default: boolean
  account_expires_at?: string | null  // the server forgets it when left out
}): Promise<ProviderConfig> {
  const body: Record<string, unknown> = {
    provider_type: payload.provider_type,
    name: payload.name,
    is_enabled: payload.is_enabled,
    is_default: payload.is_default,
  }
  if (payload.provider_config_id) body.provider_config_id = payload.provider_config_id
  if (payload.api_key)            body.api_key = payload.api_key
  if (payload.account_expires_at) body.account_expires_at = payload.account_expires_at
  return request<ProviderConfig>('/api/v2/providers', {
    method: 'POST',
    body: JSON.stringify(body),
  })
}

/** The server saves the whole profile: a name or an expiry date left out is reset. */
export function updateProviderConfig(
  config: ProviderConfig,
  change: { is_enabled?: boolean; is_default?: boolean },
): Promise<ProviderConfig> {
  return request<ProviderConfig>('/api/v2/providers', {
    method: 'POST',
    body: JSON.stringify({
      provider_config_id: config.id,
      provider_type: config.provider_type,
      name: config.name,
      account_expires_at: config.account_expires_at,
      ...change,
    }),
  })
}

export function deleteProviderConfig(id: string): Promise<null> {
  return request<null>(`/api/v2/providers/${id}`, { method: 'DELETE' })
}

export interface ProviderTestResult {
  ok: boolean
  provider_config_id: string
  provider_type: string
  provider_profile_name: string
  account_expires_at: string | null
  provider_user: Record<string, unknown> | null
}

export function testProviderConfig(id: string): Promise<ProviderTestResult> {
  return request<ProviderTestResult>(`/api/v2/provider-runtime/test/${id}`)
}
