import { useState, useEffect, useCallback } from 'react'
import { RefreshCw, CheckCircle2, XCircle, Loader2 } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { getMaintenanceStatus } from '@/api/admin-maintenance'
import type { MaintenanceStatus, MaintenancePath } from './admin.types'
import Loading from '@/components/common/Loading'
import ServerError from '@/components/common/ServerError'
import { writeBytes } from '@/lib/formatBytes'
import { formatDateTime } from '@/lib/formatDate'
import { stateWords } from '@/lib/serverMessages/states'
import { useI18n } from '@/i18n'

function CheckItem({ label, ok, detail }: { label: string; ok: boolean; detail: string }) {
  return (
    <div className="flex items-start gap-3 rounded-md border border-border bg-muted/20 p-3">
      <span className={`mt-0.5 shrink-0 ${ok ? 'text-success' : 'text-destructive'}`}>
        {ok ? <CheckCircle2 size={15} aria-hidden="true" /> : <XCircle size={15} aria-hidden="true" />}
      </span>
      <div className="min-w-0">
        <p className="text-sm font-medium text-foreground">{label}</p>
        <p className="mt-0.5 text-xs [overflow-wrap:anywhere] text-muted-foreground">{detail}</p>
      </div>
    </div>
  )
}

export default function AdminMaintenance() {
  const { t, lang } = useI18n()
  const [status, setStatus] = useState<MaintenanceStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      setStatus(await getMaintenanceStatus())
    } catch (err) {
      setError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  if (loading) return <Loading label={t('loading')} />

  if (error !== null) {
    return (
      <ServerError raw={error} fallback={t('adminLoadMaintFailed')}>
        <Button size="sm" variant="outline" onClick={load}>{t('retry')}</Button>
      </ServerError>
    )
  }

  if (!status) return null

  const checkedAt = formatDateTime(status.generated_at, lang)

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${status.ok ? 'border-success/30 bg-success-soft text-success' : 'border-destructive/30 bg-destructive-soft text-destructive'}`}>
            {status.ok ? <CheckCircle2 size={12} aria-hidden="true" /> : <XCircle size={12} aria-hidden="true" />}
            {status.ok ? t('adminMaintAllOk') : t('adminMaintIssuesDetected')}
          </span>
          <span className="text-xs text-muted-foreground">{t('adminMaintCheckedAt')} {checkedAt}</span>
        </div>
        <Button size="sm" variant="outline" onClick={load} disabled={loading}>
          {loading
            ? <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />
            : <RefreshCw size={13} className="mr-1.5" aria-hidden="true" />}
          {t('refresh')}
        </Button>
      </div>

      <SectionCard title={t('adminMaintSectionApp')}>
        <div className="grid gap-3 sm:grid-cols-2">
          <CheckItem label={t('adminMaintGlobalStatus')} ok={status.ok} detail={`${t('adminMaintCheckedAt')} ${checkedAt}`} />
          <CheckItem
            label={`${status.app.name} ${status.app.version}`}
            ok={true}
            detail={`${t('adminMaintDebug')} : ${t(status.app.debug ? 'badgeEnabled' : 'badgeDisabled')}${status.app.tagline ? ` — ${status.app.tagline}` : ''}`}
          />
          <CheckItem
            label={t('adminMaintPublicUrl')}
            ok={Boolean(status.app.public_base_url)}
            detail={status.app.public_base_url || t('notConfigured')}
          />
        </div>
      </SectionCard>

      <SectionCard title={t('adminMaintSectionInfra')}>
        <div className="grid gap-3 sm:grid-cols-2">
          <CheckItem
            label={t('adminMaintDatabase')}
            ok={status.database.ok}
            detail={`${status.database.backend} — ${stateWords(status.database.message, lang)}`}
          />
          <CheckItem
            label={t('adminMaintDiskSpace')}
            ok={status.disk.ok}
            detail={`${writeBytes(status.disk.free_bytes, lang)} ${t('adminMaintFreeOf')} ${writeBytes(status.disk.total_bytes, lang)} (${status.disk.percent_free} %)`}
          />
        </div>
      </SectionCard>

      <SectionCard title={t('adminMaintSectionDirs')}>
        {status.paths.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t('adminMaintNoDirs')}</p>
        ) : (
          <div className="grid gap-3 sm:grid-cols-2">
            {status.paths.map((p: MaintenancePath) => (
              <CheckItem
                key={p.name}
                label={`${p.name}${p.required ? '' : ` ${t('adminMaintOptional')}`}`}
                ok={p.ok}
                detail={`${p.path ?? '—'} — ${stateWords(p.message, lang)}`}
              />
            ))}
          </div>
        )}
      </SectionCard>
    </div>
  )
}
