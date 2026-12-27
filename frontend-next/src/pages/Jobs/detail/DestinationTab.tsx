import { stateWords } from '@/lib/serverMessages/states'
import { useI18n } from '@/i18n'
import { formatDateTime } from '@/lib/formatDate'
import { destinationStateLabel } from './labels'
import DetailRow from './DetailRow'
import ProgressBar from './ProgressBar'
import type { RealJob } from '@/api/jobs'

export default function DestinationTab({ job, hasDestination }: { job: RealJob; hasDestination: boolean }) {
  const { t, lang } = useI18n()
  const color = job.destination_status === 'sent' ? 'bg-success' : job.destination_status === 'failed' ? 'bg-destructive' : 'bg-progress'
  return (
    <>
      {!hasDestination && !job.send_to_destination && <p className="text-sm text-muted-foreground">{t('noDestinationForJob')}</p>}
      <DetailRow label={t('labelSendConfigured')} value={job.send_to_destination ? t('yes') : t('no')} />
      <DetailRow label={t('labelSent')} value={job.sent_to_destination ? t('yes') : t('no')} />
      <DetailRow label={t('labelStatus')} value={destinationStateLabel(job.destination_status, t)} />
      {job.destination_progress > 0 && <ProgressBar percent={job.destination_progress} label={t('labelDestProgress')} colorClass={color} />}
      <DetailRow label={t('labelMessage')} value={job.destination_message && stateWords(job.destination_message, lang)} />
      <DetailRow label={t('labelPath')} value={job.destination_display_path ?? job.destination_path} />
      <DetailRow label={t('labelLastAttempt')} value={formatDateTime(job.destination_last_attempt, lang)} />
      <DetailRow label={t('labelSentAt')} value={formatDateTime(job.sent_to_destination_at, lang)} />
    </>
  )
}
