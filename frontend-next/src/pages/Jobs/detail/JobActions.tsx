import { useState } from 'react'
import { CircleX, Copy, Loader2, Play, RefreshCcw, RefreshCw, Send, Trash2, Unlock, type LucideIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'
import InlineSelector from './InlineSelector'
import type { JobCapabilities } from '../JobCapabilities'
import type { JobActionPayload } from '../jobActions'
import type { RealJob, RealJobDestinationConfig, RealJobProviderConfig } from '@/api/jobs'

interface Props {
  job: RealJob
  cap: JobCapabilities
  links: string[]
  busy: boolean
  onAction: (action: string, jobId: string, payload?: JobActionPayload) => Promise<void>
  onDeleteRequest: (jobId: string) => void
  /** Shows the tab that follows a transfer. */
  onTransfer: () => void
}

interface ActionProps {
  icon?: LucideIcon
  label: string
  busy: boolean
  danger?: boolean
  title?: string
  onClick: () => void
}

function Action({ icon: Icon, label, busy, danger, title, onClick }: ActionProps) {
  return (
    <Button type="button" size="sm" variant={danger ? 'destructive' : 'outline'} disabled={busy} title={title} onClick={onClick}>
      {busy ? <Loader2 size={13} className="animate-spin" aria-hidden="true" /> : Icon && <Icon size={13} aria-hidden="true" />}
      {label}
    </Button>
  )
}

/** Every action the job allows, and the choice some of them need first. */
export default function JobActions({ job, cap, links, busy, onAction, onDeleteRequest, onTransfer }: Props) {
  const { t } = useI18n()
  const [showDestSelector, setShowDestSelector] = useState<'send' | 'other' | null>(null)
  const [showProvSelector, setShowProvSelector] = useState(false)

  const destLabel = (d: RealJobDestinationConfig) => d.name || d.destination_type || d.id
  const provLabel = (p: RealJobProviderConfig) => p.name || p.provider_type || p.id

  async function handleSendDirect() {
    setShowProvSelector(false)
    if (cap.activeDestinations.length > 1) { setShowDestSelector('send'); return }
    onTransfer()
    await onAction('send_to_destination', job.id, { destination_config_id: cap.activeDestinations[0]?.id })
  }

  async function handleResend() {
    onTransfer()
    await onAction('resend', job.id, { destination_config_id: job.destination_config_id ?? undefined })
  }

  async function handleSendOther() {
    setShowProvSelector(false)
    const alts = cap.activeDestinations.filter((d) => d.id !== job.destination_config_id)
    if (alts.length === 1) { onTransfer(); await onAction('send_to_destination', job.id, { destination_config_id: alts[0].id }); return }
    setShowDestSelector('other')
  }

  async function handleClone() {
    setShowDestSelector(null)
    if (cap.otherProviders.length === 1) { await onAction('clone_with_provider', job.id, { provider_config_id: cap.otherProviders[0].id }); return }
    setShowProvSelector(true)
  }

  return (
    <>
      <div className="flex flex-wrap items-center gap-1.5">
        {(cap.canCopySingle || cap.canCopyAll) && (
          <Action icon={Copy} busy={false} label={links.length > 1 ? t('copyAll') : t('copyLink')}
            onClick={() => void navigator.clipboard.writeText(links.join('\n')).catch(() => undefined)} />
        )}
        {cap.canUnrestrict && (
          <Action icon={Unlock} busy={busy} label={links.length > 0 ? t('regenerate') : t('generateLink')}
            title={links.length > 0 ? t('regenerateDirectLinkTooltip') : t('generateDirectLinkTooltip')}
            onClick={() => void onAction('unrestrict', job.id)} />
        )}
        {cap.canRefresh && <Action icon={RefreshCw} busy={busy} label={t('refresh')} onClick={() => void onAction('refresh', job.id)} />}
        {cap.canSelectFiles && <Action busy={busy} label={t('selectAllFiles')} onClick={() => void onAction('select_files', job.id)} />}
        {(cap.canSendDirect || cap.canChooseSendDest) && <Action icon={Send} busy={busy} label={t('send')} onClick={() => void handleSendDirect()} />}
        {cap.canResend && <Action icon={Send} busy={busy} label={t('resend')} onClick={() => void handleResend()} />}
        {cap.canSendOtherDest && <Action icon={Send} busy={busy} label={t('otherDest')} onClick={() => void handleSendOther()} />}
        {cap.canStart && <Action icon={Play} busy={busy} label={t('start')} onClick={() => void onAction('start', job.id)} />}
        {cap.canRestart && <Action icon={RefreshCcw} busy={busy} label={t('restart')} onClick={() => void onAction('restart', job.id)} />}
        {cap.canCloneWithProvider && <Action icon={Copy} busy={busy} label={t('clone')} onClick={() => void handleClone()} />}
        {cap.canCancel && <Action danger icon={CircleX} busy={busy} label={t('cancelJob')} onClick={() => void onAction('cancel', job.id)} />}
        {cap.canCancelLocalDownload && (
          <Action danger icon={CircleX} busy={busy} label={t('stopDownload')} onClick={() => void onAction('cancel_local_download', job.id)} />
        )}
        <Button type="button" size="sm" variant="destructive" disabled={busy} onClick={() => onDeleteRequest(job.id)}>
          <Trash2 size={13} aria-hidden="true" /> {t('delete')}
        </Button>
      </div>

      {/* The two choices are mutually exclusive. */}
      {showDestSelector && (
        <InlineSelector<RealJobDestinationConfig>
          title={showDestSelector === 'other' ? t('selectAnotherDestination') : t('selectDestination')}
          items={showDestSelector === 'other'
            ? cap.activeDestinations.filter((d) => d.id !== job.destination_config_id)
            : cap.activeDestinations}
          labelFn={destLabel}
          onSelect={(d) => { setShowDestSelector(null); onTransfer(); void onAction('send_to_destination', job.id, { destination_config_id: d.id }) }}
          onCancel={() => setShowDestSelector(null)}
        />
      )}
      {showProvSelector && (
        <InlineSelector<RealJobProviderConfig>
          title={t('selectProviderClone')}
          items={cap.otherProviders}
          labelFn={provLabel}
          onSelect={(p) => { setShowProvSelector(false); void onAction('clone_with_provider', job.id, { provider_config_id: p.id }) }}
          onCancel={() => setShowProvSelector(false)}
        />
      )}
    </>
  )
}
