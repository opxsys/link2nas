import { useMemo } from 'react'
import { Link } from 'react-router-dom'
import PageHeader from '@/components/layout/PageHeader'
import SectionCard from '@/components/common/SectionCard'
import ServerError from '@/components/common/ServerError'
import { buttonVariants } from '@/components/ui/button'
import { useNotificationsState } from './useNotificationsState'
import NotificationSummaryCards from './NotificationSummaryCards'
import NotificationRulesTable from './NotificationRulesTable'
import NotificationEventsTimeline from './NotificationEventsTimeline'
import NotificationChannelsPanel from './NotificationChannelsPanel'
import NotificationTestPanel from './NotificationTestPanel'
import { useI18n } from '@/i18n'

function isToday(iso: string): boolean {
  return new Date(iso).toDateString() === new Date().toDateString()
}

export default function Notifications() {
  const { t } = useI18n()
  const state = useNotificationsState()

  const summary = useMemo(
    () => ({
      enabledRules: state.rules.filter((r) => r.is_enabled).length,
      eventsToday: state.events.filter((e) => isToday(e.created_at)).length,
      failedDeliveries: state.events.filter((e) => e.status === 'failed').length,
      pending: state.events.filter((e) => e.status === 'pending').length,
    }),
    [state.rules, state.events],
  )
  // With no channel there is nothing to count, to route or to test.
  const unset = !state.loading && state.configs.length === 0

  return (
    <>
      <PageHeader title={t('notifPageTitle')} description={t('notifPageDesc')} />
      <div className="flex flex-col gap-6">
        {state.error !== null ? (
          <ServerError raw={state.error} fallback={t('notificationsLoadFailed')} />
        ) : (
          <>
            {unset ? (
              <SectionCard title={t('notifStartTitle')} description={t('notifStartDesc')}>
                <Link to="/settings?section=notifications" className={buttonVariants()}>{t('notifStartAction')}</Link>
              </SectionCard>
            ) : (
              <>
                <NotificationSummaryCards {...summary} loading={state.loading} />
                {state.toggleRefusal !== null && <ServerError raw={state.toggleRefusal} fallback={t('saveFailed')} />}
                <NotificationRulesTable rules={state.rules} configs={state.configs} loading={state.loading} onToggle={state.toggleRule} />
              </>
            )}
            <div className="grid items-start gap-6 xl:grid-cols-2">
              {(!unset || state.events.length > 0) && (
                <NotificationEventsTimeline events={state.events} configs={state.configs} loading={state.loading} />
              )}
              {!unset && (
                <NotificationChannelsPanel configs={state.configs} smtpEnabled={state.smtpEnabled} loading={state.loading} />
              )}
            </div>
            {state.configs.length > 0 && (
              <NotificationTestPanel
                configs={state.configs}
                smtpEnabled={state.smtpEnabled}
                testConfigId={state.testConfigId}
                testStatus={state.testStatus}
                testRefusal={state.testRefusal}
                onConfigChange={state.setTestConfigId}
                onSend={state.runTest}
              />
            )}
          </>
        )}
      </div>
    </>
  )
}
