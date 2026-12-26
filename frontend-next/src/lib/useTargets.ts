// The provider and destination a new job goes to, starting from the defaults.
import { useEffect, useMemo, useState } from 'react'
import type { ProviderConfig } from '@/api/provider-configs'
import type { DestinationConfig } from '@/api/destination-configs'
import type { Target } from './submission'

export function useTargets(providers: ProviderConfig[] | null, destinations: DestinationConfig[] | null) {
  const enabledProviders = useMemo(() => (providers ?? []).filter((p) => p.is_enabled), [providers])
  const enabledDestinations = useMemo(() => (destinations ?? []).filter((d) => d.is_enabled), [destinations])
  const [providerId, setProviderId] = useState('')
  const [destinationId, setDestinationId] = useState('')
  const [linksOnly, setLinksOnly] = useState(true)
  const [seen, setSeen] = useState(false)

  useEffect(() => {
    if (!providers || !destinations) return
    if (!enabledProviders.some((p) => p.id === providerId)) {
      setProviderId((enabledProviders.find((p) => p.is_default) ?? enabledProviders[0])?.id ?? '')
    }
    // Only a default destination is chosen on its own, never just any.
    const fallback = enabledDestinations.find((d) => d.is_default)
    const chosenGone = destinationId && !enabledDestinations.some((d) => d.id === destinationId)
    if (!seen || chosenGone) {
      setDestinationId(fallback?.id ?? '')
      setLinksOnly(!fallback)
      setSeen(true)
    }
  }, [providers, destinations, enabledProviders, enabledDestinations, providerId, destinationId, seen])

  const chooseLinksOnly = (value: boolean) => {
    setLinksOnly(value)
    if (!value && !destinationId) setDestinationId(enabledDestinations[0]?.id ?? '')
  }

  const target: Target = { providerId, destinationId: linksOnly ? undefined : destinationId || undefined }

  return {
    providers: enabledProviders,
    destinations: enabledDestinations,
    providerId, setProviderId,
    destinationId, setDestinationId,
    linksOnly, setLinksOnly: chooseLinksOnly,
    target,
  }
}

export type Targets = ReturnType<typeof useTargets>
