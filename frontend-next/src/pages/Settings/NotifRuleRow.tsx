import { useState } from 'react'
import { Bell, Pencil, Trash2, Loader2 } from 'lucide-react'
import RowAction, { ROW_ACTIONS } from './RowAction'
import { updateNotificationRule } from '@/api/notifications'
import type { NotificationConfig, NotificationRule } from '@/pages/Notifications/notifications.types'
import { useErrorText } from '@/lib/serverMessages/useErrorText'
import { useI18n, type TranslationKey } from '@/i18n'
import DismissButton from '@/components/common/DismissButton'

const SEV_CLASS: Record<string, string> = {
  info:     'border-border bg-muted text-muted-foreground',
  warning:  'border-warning/30 bg-warning-soft text-warning',
  error:    'border-destructive/30 bg-destructive-soft text-destructive',
  critical: 'border-destructive/30 bg-destructive-soft text-destructive',
}
const SEV_LABEL: Record<string, TranslationKey> = { info: 'sevInfo', warning: 'sevWarning', error: 'sevError', critical: 'sevCritical' }
const BADGE = 'inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-medium'

interface Props {
  rule: NotificationRule
  configs: NotificationConfig[]
  emailBlocked: boolean
  onEdit: () => void
  onDelete: () => void
  onToggled: (updated: NotificationRule) => void
}

export default function NotifRuleRow({ rule, configs, emailBlocked, onEdit, onDelete, onToggled }: Props) {
  const { t } = useI18n()
  const errorText = useErrorText()
  const [toggling, setToggling] = useState(false)
  const [toggleError, setToggleError] = useState<string | null>(null)
  const cfg = configs.find(c => c.id === rule.config_id)
  const isEmailRule = cfg?.channel === 'email'
  const blocked = isEmailRule && emailBlocked

  async function handleToggle() {
    const next = !rule.is_enabled
    setToggling(true)
    setToggleError(null)
    try {
      const updated = await updateNotificationRule(rule.id, { is_enabled: next })
      onToggled(updated)
    } catch (err) {
      setToggleError(errorText(err, t('saveFailed')))
    } finally {
      setToggling(false)
    }
  }

  return (
    <div className={`flex flex-wrap items-center gap-3 rounded-lg border border-border p-3 ${blocked ? 'opacity-60' : ''}`}>
      <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-muted">
        <Bell size={14} aria-hidden="true" />
      </div>
      <div className="min-w-0 grow basis-40">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-sm font-medium text-foreground">{rule.name}</span>
          <span className={`${BADGE} ${SEV_CLASS[rule.severity_min] ?? SEV_CLASS.info}`}>
            {t('sevFrom')} {SEV_LABEL[rule.severity_min] ? t(SEV_LABEL[rule.severity_min]) : rule.severity_min}
          </span>
          {cfg && <span className="text-xs text-muted-foreground">{cfg.name}</span>}
        </div>
        {rule.event_types.length > 0 ? (
          <p className="mt-0.5 break-words text-xs text-muted-foreground">
            {t('labelEventsPrefix')} {rule.event_types.join(', ')}
          </p>
        ) : (
          <p className="mt-0.5 text-xs text-muted-foreground">{t('allEvents')}</p>
        )}
        {toggleError && (
          <div className="mt-2 flex items-center justify-between gap-2 rounded-md border border-destructive/30 bg-destructive-soft px-2.5 py-1.5 text-xs text-destructive">
            <span>{toggleError}</span>
            <DismissButton onClick={() => setToggleError(null)} />
          </div>
        )}
      </div>
      <div className={ROW_ACTIONS}>
        <label className={`flex items-center gap-2 px-2.5 pointer-coarse:min-h-11 ${blocked ? 'cursor-not-allowed' : 'cursor-pointer'}`}>
          {toggling
            ? <Loader2 size={13} className="animate-spin text-muted-foreground" aria-hidden="true" />
            : (
              <input
                type="checkbox"
                checked={rule.is_enabled}
                disabled={blocked}
                onChange={handleToggle}
                className="h-4 w-4 rounded border-input accent-primary disabled:opacity-50"
                aria-label={`${rule.is_enabled ? t('toggleOn') : t('toggleOff')}, ${rule.name}`}
              />
            )
          }
          <span className="text-xs text-foreground">{rule.is_enabled ? t('toggleOn') : t('toggleOff')}</span>
        </label>
        <RowAction icon={Pencil} label={t('titleEdit')}
          aria-label={`${t('titleEdit')} ${rule.name}`} onClick={onEdit} />
        <RowAction icon={Trash2} label={t('delete')} danger className="ml-auto"
          aria-label={`${t('delete')} ${rule.name}`} onClick={onDelete} />
      </div>
    </div>
  )
}
