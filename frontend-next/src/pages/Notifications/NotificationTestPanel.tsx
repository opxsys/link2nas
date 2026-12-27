import { Loader2, Info } from 'lucide-react'
import Notice from '@/components/common/Notice'
import ServerError from '@/components/common/ServerError'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'
import type { NotificationConfig, TestStatus } from './notifications.types'
import { FIELD } from '@/components/ui/field'
import { cn } from '@/lib/utils'
import { CHANNELS } from './channels'

const SELECT = cn(FIELD, 'w-auto max-w-full')

interface Props {
  configs: NotificationConfig[]
  smtpEnabled: boolean | null
  testConfigId: string
  testStatus: TestStatus
  testRefusal: string
  onConfigChange: (id: string) => void
  onSend: () => void
}

export default function NotificationTestPanel({
  configs,
  smtpEnabled,
  testConfigId,
  testStatus,
  testRefusal,
  onConfigChange,
  onSend,
}: Props) {
  const { t } = useI18n()
  const selectedConfig = configs.find(c => c.id === testConfigId)
  const smtpDisabled = smtpEnabled === false
  const isEmailSelected = selectedConfig?.channel === 'email'
  const blocked = isEmailSelected && smtpDisabled
  const sending = testStatus === 'sending'

  return (
    <SectionCard
      title={t('notifTestTitle')}
      description={t('notifTestDesc')}
    >
      <div className="flex flex-col gap-4">
        <div className="flex flex-wrap items-end gap-3">
          <div className="flex min-w-0 flex-col gap-1.5">
            <label htmlFor="test-config" className="text-xs font-medium text-foreground">
              {t('labelChannel')}
            </label>
            <select
              id="test-config"
              value={testConfigId}
              onChange={(e) => onConfigChange(e.target.value)}
              className={SELECT}
              disabled={sending}
            >
              {configs.map((cfg) => (
                <option key={cfg.id} value={cfg.id}>
                  {cfg.name} ({CHANNELS[cfg.channel]?.name ?? cfg.channel})
                </option>
              ))}
            </select>
          </div>
          <Button
            size="sm"
            onClick={onSend}
            disabled={sending || blocked || !testConfigId}
          >
            {sending && (
              <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />
            )}
            {t('notifTestSendBtn')}
          </Button>
        </div>

        {blocked && <Notice tone="warning" text={t('adminSmtpNotTestable')} />}
        {testStatus === 'sent' && <Notice tone="success" text={`${t('notifTestSentPre')} ${selectedConfig?.name ?? t('labelChannel')}.`} />}
        {testStatus === 'failed' && <ServerError raw={testRefusal} fallback={t('notifTestFailedMsg')} />}

        <div className="flex items-start gap-2 rounded-md bg-muted/50 p-3 text-xs text-muted-foreground">
          <Info size={13} className="mt-0.5 shrink-0" aria-hidden="true" />
          {t('notifTestInfoNote')}
        </div>
      </div>
    </SectionCard>
  )
}
