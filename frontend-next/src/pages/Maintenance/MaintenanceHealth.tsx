import { Globe, Database, HardDrive } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import ServiceStatusCard from '@/components/common/ServiceStatusCard'
import type { MaintenanceStatus } from '@/pages/Admin/admin.types'
import { writeBytes, writePercent } from '@/lib/formatBytes'
import { useI18n } from '@/i18n'

export default function MaintenanceHealth({ status }: { status: MaintenanceStatus }) {
  const { t, lang } = useI18n()

  return (
    <SectionCard title={t('maintHealthTitle')}>
      <div className="grid grid-cols-[repeat(auto-fit,minmax(13rem,1fr))] gap-3">
        <ServiceStatusCard name={t('maintAppService')} icon={Globe} status="ok" statusLabel={t('maintRunning')}
          detail={`${status.app.name} ${status.app.version}`} />
        <ServiceStatusCard name={t('maintDbService')} icon={Database}
          status={status.database.ok ? 'ok' : 'error'}
          statusLabel={status.database.ok ? t('maintConnected') : t('maintError')}
          detail={status.database.backend} />
        <ServiceStatusCard name={t('maintDiskService')} icon={HardDrive}
          status={status.disk.ok ? 'ok' : 'error'}
          statusLabel={status.disk.ok ? t('maintStatusOk') : t('maintError')}
          detail={`${writeBytes(status.disk.free_bytes, lang)} ${t('free')} (${writePercent(status.disk.percent_free, lang)})`} />
      </div>
    </SectionCard>
  )
}
