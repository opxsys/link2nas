import { useState, useEffect, useCallback } from 'react'
import { CheckCircle2, XCircle, RefreshCw } from 'lucide-react'
import Loading from '@/components/common/Loading'
import { writeBytes, writePercent } from '@/lib/formatBytes'
import { formatDateTime } from '@/lib/formatDate'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { formatAppVersion } from '@/lib/appVersion'
import { useI18n } from '@/i18n'
import { getMaintenanceStatus } from '@/api/admin-maintenance'
import { getSmtpSettings } from '@/api/admin-smtp'
import { getGeneralSettings } from '@/api/admin-settings'
import { getRuntimeSettings } from '@/api/admin-runtime'
import { listUsers } from '@/api/admin-users'
import { listAnnouncements } from '@/api/admin-announcements'
import type {
  MaintenanceStatus, RealSmtpSettings, GeneralSettings,
  RuntimeSettings, RealUser, RealAnnouncement,
} from './admin.types'

function ok<T>(r: PromiseSettledResult<T>): T | null {
  return r.status === 'fulfilled' ? r.value : null
}

function ConfigRow({ label, value, bad, mono }: { label: string; value: string; bad?: boolean; mono?: boolean }) {
  return (
    <div className="flex flex-wrap items-baseline gap-x-4 gap-y-0.5 py-2 first:pt-0 last:pb-0">
      <dt className="w-32 shrink-0 text-xs font-medium text-muted-foreground">{label}</dt>
      <dd className={cn('min-w-0 flex-1 basis-40 text-sm [overflow-wrap:anywhere]', mono && 'font-mono text-xs', bad ? 'text-destructive' : 'text-foreground')}>
        {value}
      </dd>
    </div>
  )
}

interface Props {
  singleUserMode?: boolean
}

export default function AdminOverview({ singleUserMode }: Props) {
  const { t, lang } = useI18n()
  const [maintenance, setMaintenance] = useState<MaintenanceStatus | null>(null)
  const [smtp, setSmtp] = useState<RealSmtpSettings | null>(null)
  const [general, setGeneral] = useState<GeneralSettings | null>(null)
  const [runtime, setRuntime] = useState<RuntimeSettings | null>(null)
  const [users, setUsers] = useState<RealUser[] | null>(null)
  const [announcements, setAnnouncements] = useState<RealAnnouncement[] | null>(null)
  const [loading, setLoading] = useState(true)

  const load = useCallback(async () => {
    setLoading(true)
    const [m, s, g, r, u, a] = await Promise.allSettled([
      getMaintenanceStatus(),
      getSmtpSettings(),
      getGeneralSettings(),
      getRuntimeSettings(),
      listUsers(),
      listAnnouncements(),
    ])
    setMaintenance(ok(m))
    setSmtp(ok(s))
    setGeneral(ok(g))
    setRuntime(ok(r))
    setUsers(ok(u))
    setAnnouncements(ok(a))
    setLoading(false)
  }, [])

  useEffect(() => { load() }, [load])

  const smtpReady = smtp ? smtp.enabled && smtp.host.trim() !== '' : null
  const now = new Date()

  const userStats = users ? {
    total:      users.length,
    active:     users.filter((u) => u.is_active).length,
    disabled:   users.filter((u) => !u.is_active).length,
    unverified: users.filter((u) => !u.email_verified).length,
    expired:    users.filter((u) => Boolean(u.account_expires_at && new Date(u.account_expires_at) < now)).length,
    superAdmins: users.filter((u) => u.is_super_admin).length,
  } : null

  const runtimeEnabled = runtime ? [
    runtime.notifications.dispatcher.enabled,
    runtime.jobs.orchestrator.enabled,
    runtime.downloads.local_worker.enabled,
  ].filter(Boolean).length : null

  const activeAnn = announcements ? announcements.filter((a) => a.is_active).length : null

  if (loading) return <Loading label={t('adminLoadingOverview')} />

  const smtpState = smtpReady === null ? null
    : smtpReady ? `${smtp!.host}:${smtp!.port}`
    : smtp!.host.trim() !== '' ? t('badgeDisabled') : t('notConfigured')

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        {maintenance ? (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className={cn('flex items-center gap-2 text-sm font-medium', maintenance.ok ? 'text-success' : 'text-destructive')}>
              {maintenance.ok
                ? <CheckCircle2 size={15} aria-hidden="true" />
                : <XCircle size={15} aria-hidden="true" />}
              {maintenance.ok ? t('adminAllSystemsOk') : t('adminIssuesDetected')}
            </span>
            <span className="text-xs text-muted-foreground">
              {t('adminCheckedWord')} {formatDateTime(maintenance.generated_at, lang)}
            </span>
          </div>
        ) : (
          <span className="text-sm text-muted-foreground">{t('adminStatusUnavailable')}</span>
        )}
        <Button size="sm" variant="outline" className="gap-1.5" onClick={load}>
          <RefreshCw size={13} aria-hidden="true" />
          {t('refresh')}
        </Button>
      </div>

      {!singleUserMode && (
        <SectionCard title={t('adminUserAccounts')}>
          {userStats ? (
            <dl className="grid grid-cols-[repeat(auto-fit,minmax(7rem,1fr))] gap-x-4 gap-y-3">
              {([
                [t('adminStatTotal'),       userStats.total,       false],
                [t('badgeActive'),          userStats.active,      false],
                [t('badgeDisabled'),        userStats.disabled,    userStats.disabled > 0],
                [t('adminStatUnverified'),  userStats.unverified,  userStats.unverified > 0],
                [t('badgeExpired'),         userStats.expired,     userStats.expired > 0],
                [t('adminStatSuperAdmins'), userStats.superAdmins, false],
              ] as [string, number, boolean][]).map(([label, value, warn]) => (
                <div key={label} className="flex flex-col-reverse">
                  <dt className="text-xs text-muted-foreground">{label}</dt>
                  <dd className={cn('text-xl font-semibold', warn ? 'text-warning' : 'text-foreground')}>{value}</dd>
                </div>
              ))}
            </dl>
          ) : (
            <p className="text-sm text-muted-foreground">{t('adminUserDataUnavailable')}</p>
          )}
        </SectionCard>
      )}

      <SectionCard title={t('adminConfiguration')}>
        {!general && !maintenance && !smtp && runtimeEnabled === null ? (
          <p className="text-sm text-muted-foreground">{t('adminConfigUnavailable')}</p>
        ) : (
        <dl className="divide-y divide-border">
          {general && (
            <ConfigRow
              label={t('maintInfoAppName')}
              value={`${general.app_name}${maintenance ? ` ${formatAppVersion(maintenance.app.version)}` : ''}`}
            />
          )}
          {general?.effective_public_base_url && (
            <ConfigRow label={t('maintInfoPublicUrl')} value={general.effective_public_base_url} mono />
          )}
          {maintenance && (
            <ConfigRow
              label={t('adminDiskFreeLabel')}
              value={`${writePercent(maintenance.disk.percent_free, lang)} · ${writeBytes(maintenance.disk.free_bytes, lang)} ${t('adminCfgAvailable')}`}
              bad={!maintenance.disk.ok}
            />
          )}
          {maintenance && (
            <ConfigRow
              label={t('adminCfgDatabase')}
              value={`${maintenance.database.backend} — ${maintenance.database.ok ? t('adminCfgConnected') : t('adminCfgDbError')}`}
              bad={!maintenance.database.ok}
            />
          )}
          {smtpState !== null && <ConfigRow label="SMTP" value={smtpState} bad={!smtpReady} />}
          {runtimeEnabled !== null && (
            <ConfigRow
              label={t('adminNavRuntime')}
              value={`${runtimeEnabled}/3 ${t('adminCfgSvcEnabled')}`}
              bad={runtimeEnabled < 3}
            />
          )}
          {!singleUserMode && announcements !== null && (
            <ConfigRow
              label={t('adminNavAnnouncements')}
              value={`${t('adminCfgActiveCount')} ${activeAnn} · ${t('adminStatTotal')} : ${announcements.length}`}
            />
          )}
        </dl>
        )}
      </SectionCard>
    </div>
  )
}
