import { useI18n } from '@/i18n'
import { formatDateTime } from '@/lib/formatDate'
import { sourceLabel } from './labels'
import DetailRow from './DetailRow'
import type { RealJob } from '@/api/jobs'

export default function TechnicalTab({ job }: { job: RealJob }) {
  const { t, lang } = useI18n()
  return (
    <>
      <DetailRow label={t('labelJobId')} value={job.id} />
      <DetailRow label={t('labelSourceType')} value={sourceLabel(job.source_type, t)} />
      <DetailRow label={t('labelOutputMode')} value={job.output_mode} />
      <DetailRow label={t('labelProviderResource')} value={job.provider_resource_id} />
      <DetailRow label={t('labelProviderStatus')} value={job.provider_status} />
      <DetailRow label={t('colCreated')} value={formatDateTime(job.created_at, lang)} />
      <DetailRow label={t('labelUpdated')} value={formatDateTime(job.updated_at, lang)} />
      <DetailRow label={t('labelStarted')} value={formatDateTime(job.started_at, lang)} />
      <DetailRow label={t('labelCompleted')} value={formatDateTime(job.completed_at, lang)} />
      <DetailRow label={t('labelCancelled')} value={formatDateTime(job.cancelled_at, lang)} />
    </>
  )
}
