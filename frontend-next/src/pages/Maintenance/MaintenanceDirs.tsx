import { CircleCheck, CircleX, AlertCircle } from 'lucide-react'
import { cn } from '@/lib/utils'
import SectionCard from '@/components/common/SectionCard'
import type { MaintenanceStatus } from '@/pages/Admin/admin.types'
import { useI18n } from '@/i18n'

type DirStatus = 'ok' | 'error' | 'unknown'

const STATUS_ICON: Record<DirStatus, typeof CircleCheck> = {
  ok: CircleCheck,
  error: CircleX,
  unknown: AlertCircle,
}

const STATUS_CLASS: Record<DirStatus, string> = {
  ok: 'text-success',
  error: 'text-destructive',
  unknown: 'text-warning',
}

interface Props {
  status: MaintenanceStatus
}

export default function MaintenanceDirs({ status }: Props) {
  const { t } = useI18n()

  const STATUS_LABEL: Record<DirStatus, string> = {
    ok: t('maintStatusOk'),
    error: t('maintStatusError'),
    unknown: t('maintStatusUnknown'),
  }

  if (status.paths.length === 0) {
    return (
      <SectionCard title={t('maintDirsTitle')}>
        <p className="text-sm text-muted-foreground">{t('maintNoDirs')}</p>
      </SectionCard>
    )
  }

  return (
    <SectionCard title={t('maintDirsTitle')}>
      <ul className="divide-y divide-border">
        {status.paths.map((p) => {
          const dirStatus: DirStatus = p.ok ? 'ok' : p.path === null ? 'unknown' : 'error'
          const Icon = STATUS_ICON[dirStatus]
          return (
            <li key={p.name} className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-0.5 py-2.5 first:pt-0 last:pb-0">
              <div className="min-w-40 flex-1 [overflow-wrap:anywhere]">
                <p className="text-sm font-medium text-foreground">
                  {p.name}{!p.required && <span className="ml-1 text-xs text-muted-foreground">{t('maintDirOpt')}</span>}
                </p>
                <p className="font-mono text-xs text-muted-foreground">{p.path ?? '—'}</p>
              </div>
              <span className={cn('flex items-center gap-1.5 text-xs font-medium', STATUS_CLASS[dirStatus])}>
                <Icon size={14} aria-hidden="true" />
                {STATUS_LABEL[dirStatus]}
              </span>
            </li>
          )
        })}
      </ul>
    </SectionCard>
  )
}
