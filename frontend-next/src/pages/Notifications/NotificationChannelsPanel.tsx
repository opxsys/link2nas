import { CheckCircle2, MinusCircle, AlertTriangle } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import Loading from '@/components/common/Loading'
import { useI18n } from '@/i18n'
import { CHANNELS, channelTarget } from './channels'
import type { NotificationConfig } from './notifications.types'

function ConfigCard({ config, smtpDisabled }: { config: NotificationConfig; smtpDisabled: boolean }) {
  const { t } = useI18n()
  const target = channelTarget(config)
  const { Icon, descKey, name } = CHANNELS[config.channel] ?? CHANNELS.webhook

  return (
    <li className="flex items-start gap-3 py-3 first:pt-0 last:pb-0">
      <Icon size={18} className="mt-0.5 shrink-0 text-muted-foreground" aria-hidden="true" />
      <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold text-foreground">{config.name}</span>
          <span className="text-xs text-muted-foreground">({name})</span>
          {target && config.is_enabled ? (
            <span className="inline-flex items-center gap-1 rounded-full border border-success/30 bg-success-soft px-1.5 py-0.5 text-xs text-success">
              <CheckCircle2 size={10} aria-hidden="true" />
              {t('badgeActive')}
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 rounded-full border border-border bg-muted px-1.5 py-0.5 text-xs text-muted-foreground">
              <MinusCircle size={10} aria-hidden="true" />
              {t(target ? 'badgeDisabled' : 'notConfigured')}
            </span>
          )}
        </div>
        <p className="mt-0.5 text-xs text-muted-foreground">{t(descKey)}</p>
        {target && <p className="mt-1 font-mono text-xs text-muted-foreground">{target}</p>}
        {config.channel === 'email' && smtpDisabled && (
          <p className="mt-2 flex items-start gap-1.5 text-xs text-warning">
            <AlertTriangle size={12} className="mt-0.5 shrink-0" aria-hidden="true" />
            {t('adminSmtpNotTestable')}
          </p>
        )}
      </div>
    </li>
  )
}

interface Props {
  configs: NotificationConfig[]
  smtpEnabled: boolean | null
  loading: boolean
}

export default function NotificationChannelsPanel({ configs, smtpEnabled, loading }: Props) {
  const { t } = useI18n()

  return (
    <SectionCard title={t('notifChannelsTitle')} description={t('notifChannelsDesc')}>
      {loading && <Loading label={t('notifLoadingChannels')} />}
      {!loading && (
        <ul className="divide-y divide-border">
          {configs.map((config) => (
            <ConfigCard key={config.id} config={config} smtpDisabled={smtpEnabled === false} />
          ))}
        </ul>
      )}
    </SectionCard>
  )
}
