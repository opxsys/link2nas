import { Link as LinkIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'
import { formatDateTime } from '@/lib/formatDate'
import { formatBytes, jobDestination, jobProvider } from '../jobs.types'
import { jobCycle } from '../jobCycle'
import { sourceLabel } from './labels'
import DetailRow from './DetailRow'
import type { RealJob } from '@/api/jobs'

export default function SummaryTab({ job, hasLinks, onOpenLinks }: { job: RealJob; hasLinks: boolean; onOpenLinks: () => void }) {
  const { t, lang } = useI18n()
  return (
    <>
      {job.status === 'waiting_files_selection' && (
        <p className="rounded-md border border-warning/30 bg-warning-soft px-3 py-2 text-sm text-warning">
          {t('fileSelectionPre')} <span className="font-semibold">{t('selectAllFiles')}</span> {t('fileSelectionMid')}{' '}
          <span className="font-semibold">{t('tabFiles')}</span> {t('fileSelectionPost')}
        </p>
      )}
      <DetailRow label={t('labelSourceType')} value={sourceLabel(job.source_type, t)} />
      <DetailRow label={t('colProvider')} value={jobProvider(job)} />
      <DetailRow label={t('colDestination')} value={jobDestination(job) ?? t('linksOnly')} />
      <DetailRow label={t('colFiles')} value={job.files.length || null} />
      <DetailRow label={t('colSize')} value={formatBytes(job.filesize, lang)} />
      {/* The provider's own word, when it says more than the status; the technical tab always has it. */}
      <DetailRow label={t('labelProviderStatus')}
        value={jobCycle(job).debrid === 'now' && job.provider_status !== job.status ? job.provider_status : null} />
      <DetailRow label={t('colCreated')} value={formatDateTime(job.created_at, lang)} />
      <DetailRow label={t('labelUpdated')} value={formatDateTime(job.updated_at, lang)} />
      <DetailRow label={t('labelCancelled')} value={formatDateTime(job.cancelled_at, lang)} />
      {hasLinks && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-muted px-3 py-2">
          <span className="flex min-w-0 items-center gap-2 text-sm text-muted-foreground">
            <LinkIcon size={13} className="shrink-0" aria-hidden="true" />{t('linksReadyHint')}
          </span>
          <Button type="button" variant="outline" size="sm" onClick={onOpenLinks}>{t('openLinks')}</Button>
        </div>
      )}
    </>
  )
}
