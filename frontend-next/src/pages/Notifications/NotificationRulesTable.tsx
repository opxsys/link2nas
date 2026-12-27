import { Link } from 'react-router-dom'
import { Settings } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import Loading from '@/components/common/Loading'
import { buttonVariants } from '@/components/ui/button'
import { useEventWords } from '@/lib/serverMessages/useEventWords'
import { useI18n, type TranslationKey } from '@/i18n'
import { cn } from '@/lib/utils'
import { CHANNELS } from './channels'
import type { NotificationRule, NotificationConfig } from './notifications.types'

const SEVERITY: Record<string, TranslationKey> = {
  info: 'sevThresholdInfo',
  warning: 'sevThresholdWarning',
  error: 'sevThresholdError',
  critical: 'sevThresholdCritical',
}

interface Props {
  rules: NotificationRule[]
  configs: NotificationConfig[]
  loading: boolean
  onToggle: (id: string, enabled: boolean) => Promise<void>
}

function RuleRow({ rule, channel, onToggle }: { rule: NotificationRule; channel: string; onToggle: () => void }) {
  const { t } = useI18n()
  const { type } = useEventWords()
  return (
    <li className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 py-3 first:pt-0 last:pb-0">
      <div className="min-w-48 flex-1 [overflow-wrap:anywhere]">
        <p className="text-sm font-semibold text-foreground">{rule.name}</p>
        <p className="text-xs text-muted-foreground">
          {rule.event_types.length ? rule.event_types.map(type).join(', ') : t('allEvents')}
        </p>
        <p className="text-xs text-muted-foreground">
          {t('labelChannel')} : {channel} · {t('colRuleMinSev')} : {SEVERITY[rule.severity_min] ? t(SEVERITY[rule.severity_min]) : rule.severity_min}
        </p>
      </div>
      <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground pointer-coarse:min-h-11">
        <input
          type="checkbox"
          checked={rule.is_enabled}
          onChange={onToggle}
          className="h-4 w-4 rounded border-input accent-primary"
          aria-label={`${rule.is_enabled ? t('ruleDisablePrefix') : t('ruleEnablePrefix')} ${rule.name}`}
        />
        {rule.is_enabled ? t('toggleOn') : t('toggleOff')}
      </label>
    </li>
  )
}

export default function NotificationRulesTable({ rules, configs, loading, onToggle }: Props) {
  const { t } = useI18n()

  function channel(configId: string): string {
    const config = configs.find((c) => c.id === configId)
    return config ? `${config.name} (${CHANNELS[config.channel]?.name ?? config.channel})` : '—'
  }

  return (
    <SectionCard
      title={t('notifRulesTitle')}
      description={t('notifRulesDesc')}
      actions={
        <Link to="/settings?section=notifications" className={cn(buttonVariants({ variant: 'outline', size: 'sm' }), 'gap-1.5')}>
          <Settings size={13} aria-hidden="true" />
          {t('notifManageSettings')}
        </Link>
      }
    >
      {loading && <Loading label={t('notifLoadingRules')} />}
      {!loading && rules.length === 0 && <p className="text-sm text-muted-foreground">{t('notifNoRulesText')}</p>}
      {!loading && rules.length > 0 && (
        <ul className="divide-y divide-border">
          {rules.map((rule) => (
            <RuleRow key={rule.id} rule={rule} channel={channel(rule.config_id)}
              onToggle={() => onToggle(rule.id, !rule.is_enabled)} />
          ))}
        </ul>
      )}
    </SectionCard>
  )
}
