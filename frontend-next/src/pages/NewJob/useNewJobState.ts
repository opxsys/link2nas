import { useState, useEffect } from 'react'
import { useLocation } from 'react-router-dom'
import { useI18n } from '@/i18n'
import { listProviderConfigs } from '@/api/provider-configs'
import { listDestinationConfigs } from '@/api/destination-configs'
import { allAccepted, submitLinks, submitTorrents, type SubmissionItem } from '@/lib/submission'
import { useTargets } from '@/lib/useTargets'
import type { ProviderConfig } from '@/api/provider-configs'
import type { DestinationConfig } from '@/api/destination-configs'
import type { NewJobTab } from './newJob.types'

export function useNewJobState() {
  const { t } = useI18n()
  const asked = (useLocation().state as { tab?: NewJobTab } | null)?.tab
  const [activeTab, setActiveTab] = useState<NewJobTab>(asked === 'torrent' ? 'torrent' : 'magnet')
  const [magnetLinks, setMagnetLinks] = useState('')
  const [torrentFiles, setTorrentFiles] = useState<File[]>([])

  const [providers, setProviders] = useState<ProviderConfig[] | null>(null)
  const [destinations, setDestinations] = useState<DestinationConfig[] | null>(null)
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [configsError, setConfigsError] = useState(false)
  const targets = useTargets(providers, destinations)

  const [submitting, setSubmitting] = useState(false)
  const [result, setResult] = useState<SubmissionItem[] | null>(null)

  useEffect(() => {
    let cancelled = false
    Promise.all([listProviderConfigs(), listDestinationConfigs()])
      .then(([prov, dest]) => {
        if (cancelled) return
        setProviders(prov)
        setDestinations(dest)
      })
      .catch(() => { if (!cancelled) setConfigsError(true) })
    return () => { cancelled = true }
  }, [])

  const configsLoading = !configsError && (providers === null || destinations === null)

  const canSubmit = !submitting && !configsLoading && !!targets.providerId && (
    (activeTab === 'magnet'  && magnetLinks.trim().length > 0) ||
    (activeTab === 'torrent' && torrentFiles.length > 0)
  )

  async function handleSubmit() {
    if (!canSubmit) return
    setSubmitting(true)
    setResult(null)
    if (activeTab === 'torrent') {
      const items = await submitTorrents(torrentFiles, targets.target)
      // Only the files the server holds no job for stay chosen.
      setTorrentFiles(items.flatMap((item) => (item.file && !allAccepted([item]) ? [item.file] : [])))
      setResult(items)
    } else {
      const items = await submitLinks(magnetLinks, targets.target)
      if (allAccepted(items)) setMagnetLinks('')
      setResult(items)
    }
    setSubmitting(false)
  }

  return {
    activeTab, setActiveTab,
    magnetLinks, setMagnetLinks,
    torrentFiles, setTorrentFiles,
    targets,
    advancedOpen, setAdvancedOpen,
    configsLoading,
    configsError: configsError ? t('configsLoadFailed') : null,
    submitting, canSubmit,
    result, dismissResult: () => setResult(null),
    handleSubmit,
  }
}
