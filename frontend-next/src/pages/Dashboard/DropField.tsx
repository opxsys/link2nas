// The one thing the home page is for: paste links, see where they go, send.
import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import TargetSelectors from '@/components/submission/TargetSelectors'
import SubmissionOutcome from '@/components/submission/SubmissionOutcome'
import { AREA } from '@/components/ui/field'
import { allAccepted, submitLinks, type SubmissionItem } from '@/lib/submission'
import { useTargets } from '@/lib/useTargets'
import { useI18n } from '@/i18n'
import type { ProviderConfig } from '@/api/provider-configs'
import type { DestinationConfig } from '@/api/destination-configs'

interface Props {
  /** null until read. */
  providers: ProviderConfig[] | null
  destinations: DestinationConfig[] | null
  onSent: () => void
}

const LINK = 'inline-flex min-h-8 items-center font-medium text-primary underline underline-offset-4 hover:no-underline pointer-coarse:min-h-11'

export default function DropField({ providers, destinations, onSent }: Props) {
  const { t } = useI18n()
  const targets = useTargets(providers, destinations)
  const [text, setText] = useState('')
  const [options, setOptions] = useState(false)
  const [sending, setSending] = useState(false)
  const [items, setItems] = useState<SubmissionItem[] | null>(null)

  const count = new Set(text.split('\n').map((line) => line.trim()).filter(Boolean)).size
  const ready = !sending && count > 0 && Boolean(targets.providerId)
  const provider = targets.providers.find((p) => p.id === targets.providerId)
  const destination = targets.destinations.find((d) => d.id === targets.target.destinationId)

  async function send(event: FormEvent) {
    event.preventDefault()
    if (!ready) return
    setSending(true)
    setItems(null)
    const answer = await submitLinks(text, targets.target)
    setSending(false)
    setItems(answer)
    if (allAccepted(answer)) setText('')
    onSent()
  }

  return (
    <>
      <form onSubmit={send} className="rounded-md border border-border bg-card p-4">
        <label htmlFor="drop" className="block text-base font-semibold text-foreground">{t('dropLabel')}</label>
        <div className="mt-2 flex flex-col gap-2 sm:flex-row sm:items-start">
          <textarea
            id="drop"
            rows={2}
            value={text}
            onChange={(event) => setText(event.target.value)}
            placeholder={t('dropPlaceholder')}
            spellCheck={false}
            className={`${AREA} min-w-0 font-mono sm:flex-1`}
          />
          <Button type="submit" size="lg" disabled={!ready} className="sm:h-auto sm:self-stretch">
            {sending && <Loader2 size={14} className="animate-spin" aria-hidden="true" />}
            {t('send')}
          </Button>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-x-4 text-sm text-muted-foreground">
          {provider && (
            <p>
              {count > 1 && `${count} ${t('links')} · `}
              {t('dropTo')} <strong className="text-foreground">{destination?.name ?? t('dropLinksOnly')}</strong>{' '}
              {t('dropVia')} <strong className="text-foreground">{provider.name}</strong>
            </p>
          )}
          <button type="button" aria-expanded={options} onClick={() => setOptions((open) => !open)} className={LINK}>
            {t('change')}
          </button>
          <Link to="/jobs/new" state={{ tab: 'torrent' }} className={LINK}>{t('sendTorrents')}</Link>
          {destinations !== null && targets.destinations.length === 0 && (
            <Link to="/settings?section=destinations" className={LINK}>{t('addDestination')}</Link>
          )}
        </div>
        {options && (
          <div className="mt-3 border-t border-border pt-3">
            <TargetSelectors
              providers={targets.providers}
              destinations={targets.destinations}
              providerId={targets.providerId}
              destinationId={targets.destinationId}
              linksOnly={targets.linksOnly}
              onProviderChange={targets.setProviderId}
              onDestinationChange={targets.setDestinationId}
              onLinksOnlyChange={targets.setLinksOnly}
            />
          </div>
        )}
      </form>
      {/* Present before the answer arrives, so that screen readers announce it. */}
      <div aria-live="polite" className="empty:hidden">
        {items && <SubmissionOutcome items={items} onDismiss={() => setItems(null)} />}
      </div>
    </>
  )
}
