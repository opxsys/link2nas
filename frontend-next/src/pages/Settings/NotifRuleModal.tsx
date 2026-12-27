import { useState, useId } from 'react'
import { Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { createNotificationRule, updateNotificationRule } from '@/api/notifications'
import type { NotificationConfig, NotificationRule } from '@/pages/Notifications/notifications.types'
import { useErrorText } from '@/lib/serverMessages/useErrorText'
import { useI18n, type TranslationKey } from '@/i18n'
import Modal from '@/components/common/Modal'
import { FIELD } from '@/components/ui/field'

const INPUT = FIELD
const LABEL = 'mb-1.5 block text-xs font-medium text-foreground'

const KNOWN_EVENT_TYPES = [
  'job.created', 'job.started', 'job.ready', 'job.links_ready',
  'job.completed', 'job.cancelled',
  'provider.failed', 'destination.failed',
]

const SEVERITIES: [string, TranslationKey][] = [
  ['info', 'sevInfo'], ['warning', 'sevWarning'], ['error', 'sevError'], ['critical', 'sevCritical'],
]

interface Props {
  editing: NotificationRule | null
  configs: NotificationConfig[]
  onClose: () => void
  onSaved: (rule: NotificationRule) => void
}

export default function NotifRuleModal({ editing, configs, onClose, onSaved }: Props) {
  const { t } = useI18n()
  const errorText = useErrorText()
  const isEdit = editing !== null
  const uid = useId()

  const [name, setName] = useState(editing?.name ?? '')
  const [configId, setConfigId] = useState(editing?.config_id ?? configs[0]?.id ?? '')
  const [severityMin, setSeverityMin] = useState<string>(editing?.severity_min ?? 'info')
  const [selectedTypes, setSelectedTypes] = useState<string[]>(editing?.event_types ?? [])
  const [rateLimit, setRateLimit] = useState(String(editing?.rate_limit_per_hour ?? 30))
  const [isEnabled, setIsEnabled] = useState(editing?.is_enabled ?? true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  function toggleType(evType: string) {
    setSelectedTypes(prev => prev.includes(evType) ? prev.filter(x => x !== evType) : [...prev, evType])
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    const rate = parseInt(rateLimit, 10)
    if (isNaN(rate) || rate < 0 || rate > 1000) {
      setError(t('rateLimitError'))
      return
    }
    if (!configId) {
      setError(t('selectChannelError'))
      return
    }
    setSaving(true)
    setError(null)
    const payload = {
      name, config_id: configId, severity_min: severityMin,
      event_types: selectedTypes, rate_limit_per_hour: rate, is_enabled: isEnabled,
    }
    try {
      const saved = isEdit
        ? await updateNotificationRule(editing.id, payload)
        : await createNotificationRule(payload)
      onSaved(saved)
      onClose()
    } catch (err) {
      setError(errorText(err, t('saveFailed')))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Modal title={isEdit ? t('editRule') : t('addRule')} onClose={onClose} size="md">
      <form onSubmit={handleSubmit} className="flex flex-col gap-4 p-5">
        <div>
          <label htmlFor={`${uid}-name`} className={LABEL}>{t('colName')} <span className="text-destructive">*</span></label>
          <input id={`${uid}-name`} type="text" className={INPUT} value={name} required
            onChange={e => setName(e.target.value)} disabled={saving} />
        </div>

        <div>
          <label htmlFor={`${uid}-cfg`} className={LABEL}>{t('labelChannel')} <span className="text-destructive">*</span></label>
          <select id={`${uid}-cfg`} className={INPUT} value={configId}
            onChange={e => setConfigId(e.target.value)} disabled={saving || configs.length === 0}>
            {configs.length === 0
              ? <option value="">{t('noChannelsOption')}</option>
              : configs.map(c => (
                <option key={c.id} value={c.id}>{c.name} ({c.channel})</option>
              ))}
          </select>
        </div>

        <div>
          <label htmlFor={`${uid}-sev`} className={LABEL}>{t('labelMinSeverity')}</label>
          <select id={`${uid}-sev`} className={INPUT} value={severityMin}
            onChange={e => setSeverityMin(e.target.value)} disabled={saving}>
            {SEVERITIES.map(([value, label]) => <option key={value} value={value}>{t(label)}</option>)}
          </select>
        </div>

        <div>
          <p className={`${LABEL} mb-2`}>
            {t('labelEventTypes')}
            <span className="ml-1 font-normal text-muted-foreground">{t('eventTypesHint')}</span>
          </p>
          <div className="grid gap-x-4 gap-y-1.5 sm:grid-cols-2">
            {KNOWN_EVENT_TYPES.map(evType => (
              <label key={evType} className="flex items-center gap-1.5 text-sm text-foreground pointer-coarse:min-h-11">
                <input type="checkbox" checked={selectedTypes.includes(evType)}
                  onChange={() => toggleType(evType)} disabled={saving}
                  className="h-3.5 w-3.5 rounded border-input accent-primary" />
                {evType}
              </label>
            ))}
          </div>
        </div>

        <div>
          <label htmlFor={`${uid}-rate`} className={LABEL}>
            {t('labelRateLimit')} <span className="text-muted-foreground">{t('rateLimitHint')}</span>
          </label>
          <input id={`${uid}-rate`} type="number" min={0} max={1000} className={INPUT}
            value={rateLimit} onChange={e => setRateLimit(e.target.value)} disabled={saving} />
        </div>

        <label className="flex items-center gap-2 text-sm text-foreground pointer-coarse:min-h-11">
          <input type="checkbox" checked={isEnabled} onChange={e => setIsEnabled(e.target.checked)}
            disabled={saving} className="h-4 w-4 rounded border-input accent-primary" />
          {t('labelEnabled')}
        </label>

        {error && (
          <p className="rounded-md border border-destructive/30 bg-destructive-soft px-3 py-2 text-xs text-destructive">
            {error}
          </p>
        )}

        <div className="flex justify-end gap-2 border-t border-border pt-4">
          <Button type="button" variant="outline" size="sm" onClick={onClose} disabled={saving}>{t('cancel')}</Button>
          <Button type="submit" size="sm" disabled={saving || configs.length === 0}>
            {saving && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
            {isEdit ? t('saveChanges') : t('addRule')}
          </Button>
        </div>
      </form>
    </Modal>
  )
}
