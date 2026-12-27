import { useState, useEffect, useCallback } from 'react'
import { ArrowLeft, RefreshCw } from 'lucide-react'
import Notice from '@/components/common/Notice'
import Loading from '@/components/common/Loading'
import { useSay } from '@/lib/serverMessages/useSay'
import { formatDateTime } from '@/lib/formatDate'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { getAnnouncementTracking } from '@/api/admin-announcements'
import type { AnnouncementTracking, AnnouncementTrackingRead } from './admin.types'
import { useI18n } from '@/i18n'

function StatBox({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-md border border-border bg-muted/20 p-3 text-center">
      <p className="text-xl font-semibold text-foreground">{value}</p>
      <p className="mt-0.5 text-xs text-muted-foreground">{label}</p>
    </div>
  )
}

function ReadRow({ r, showEmail }: { r: AnnouncementTrackingRead; showEmail: boolean }) {
  const { lang } = useI18n()
  const fmt = (iso: string | null | undefined) => formatDateTime(iso, lang) ?? '—'
  return (
    <tr className="hover:bg-muted/30">
      <td className="px-3 py-2 text-xs text-muted-foreground">{r.email || '—'}</td>
      <td className="px-3 py-2 text-sm text-foreground">{r.display_name || '—'}</td>
      <td className="px-3 py-2 text-xs text-muted-foreground">{fmt(r.opened_at)}</td>
      <td className="px-3 py-2 text-xs text-muted-foreground">{fmt(r.read_at)}</td>
      <td className="px-3 py-2 text-xs text-muted-foreground">{fmt(r.acknowledged_at)}</td>
      {showEmail && (
        <>
          <td className="px-3 py-2 text-xs text-muted-foreground">{fmt(r.email_sent_at)}</td>
          <td className="px-3 py-2 text-xs text-muted-foreground">
            {r.email_status
              ? <span className={r.email_status === 'sent'
                  ? 'text-success'
                  : 'text-warning'}>{r.email_status}</span>
              : '—'}
            {r.email_error && (
              <span className="ml-1 text-destructive" title={r.email_error}>(!)</span>
            )}
          </td>
        </>
      )}
    </tr>
  )
}

interface Props {
  id: string
  onBack: () => void
}

export default function AdminAnnouncementTracking({ id, onBack }: Props) {
  const { t } = useI18n()
  const say = useSay()
  const [data, setData] = useState<AnnouncementTracking | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      setData(await getAnnouncementTracking(id))
    } catch (err) {
      setError(err instanceof Error ? err.message : t('adminTrackLoadFailed'))
    } finally {
      setLoading(false)
    }
  }, [id])

  useEffect(() => { load() }, [load])

  const showEmail = data
    ? Boolean(data.announcement.send_email) ||
      data.stats.email_sent > 0 ||
      data.stats.email_failed > 0 ||
      data.stats.targeted_email_recipients > 0 ||
      data.reads.some((r) => r.email_sent_at || r.email_status)
    : false

  const headers = [t('email'), t('labelDisplayName'), t('adminStatOpened'), t('adminStatRead'), t('adminStatAcknowledged'),
    ...(showEmail ? [t('adminStatEmailSent'), t('adminTrackColEmailStatus')] : []),
  ]

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="outline" className="w-fit" onClick={onBack}>
          <ArrowLeft size={13} className="mr-1.5" aria-hidden="true" /> {t('adminBackToList')}
        </Button>
        {data && (
          <Button size="sm" variant="outline" disabled={loading} onClick={load}>
            <RefreshCw size={13} className={`mr-1.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            {t('refresh')}
          </Button>
        )}
      </div>

      {loading && !data && <Loading label={t('adminLoadingTracking')} />}

      {error && (
        <Notice tone="error" {...say(error, t('adminTrackLoadFailed'))}>
          <Button size="sm" variant="outline" onClick={load}>{t('retry')}</Button>
        </Notice>
      )}

      {data && (
        <>
          <SectionCard title={data.announcement.title} description={t('adminDeliveryStats')}>
            <div className={`grid gap-3 ${showEmail ? 'grid-cols-2 sm:grid-cols-3 xl:grid-cols-6' : 'grid-cols-3'}`}>
              <StatBox label={t('adminStatOpened')}       value={data.stats.opened} />
              <StatBox label={t('adminStatRead')}         value={data.stats.read} />
              <StatBox label={t('adminStatAcknowledged')} value={data.stats.acknowledged} />
              {showEmail && (
                <>
                  <StatBox label={t('adminStatEmailSent')}    value={data.stats.email_sent} />
                  <StatBox label={t('adminStatEmailFailed')}  value={data.stats.email_failed} />
                  <StatBox label={t('adminStatEmailTargets')} value={data.stats.targeted_email_recipients} />
                </>
              )}
            </div>
          </SectionCard>

          <SectionCard title={t('adminPerUserActivity')} bodyClassName="p-0">
            {data.reads.length === 0 ? (
              <p className="px-4 py-4 text-sm text-muted-foreground">{t('adminNoActivity')}</p>
            ) : (
              <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={t('adminPerUserActivity')}>
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-border">
                      {headers.map((h) => (
                        <th key={h} className="px-3 pb-2.5 pt-3 text-left text-xs font-medium text-muted-foreground">{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {data.reads.map((r) => (
                      <ReadRow key={r.user_id} r={r} showEmail={showEmail} />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </SectionCard>
        </>
      )}
    </div>
  )
}
