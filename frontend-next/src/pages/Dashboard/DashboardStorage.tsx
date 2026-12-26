// The disk of the server Link2NAS runs on: the bar is the space in use.
import { HardDrive, TriangleAlert } from 'lucide-react'
import { cn } from '@/lib/utils'
import { useI18n } from '@/i18n'
import type { MaintenanceDisk } from '@/pages/Admin/admin.types'

interface Props {
  disk: MaintenanceDisk | null
  loading: boolean
}

/** Disks, unlike job files, reach terabytes and can be empty. */
function formatBytes(bytes: number): string {
  if (bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  return `${(bytes / 1024 ** i).toFixed(1)} ${units[i]}`
}

export default function DashboardStorage({ disk, loading }: Props) {
  const { t } = useI18n()
  const low = disk !== null && disk.percent_free < 10
  const used = disk ? Math.max(0, Math.min(100, disk.percent_used)) : 0

  return (
    <section aria-labelledby="server-storage" className="rounded-md border border-border bg-card p-4 text-sm">
      <h2 id="server-storage" className="flex items-center gap-2 font-semibold text-foreground">
        <HardDrive size={15} aria-hidden="true" className="shrink-0 text-muted-foreground" />
        {t('serverStorage')}
      </h2>
      <p className="text-xs text-muted-foreground">{t('serverStorageNote')}</p>
      {loading ? (
        <p className="mt-2 text-muted-foreground">{t('loading')}</p>
      ) : !disk ? (
        <p className="mt-2 text-muted-foreground">{t('dashStorageUnavailable')}</p>
      ) : (
        <>
          <div
            className="mt-2 h-2.5 w-full overflow-hidden rounded-full bg-muted"
            role="progressbar"
            aria-labelledby="server-storage"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={Math.round(used)}
          >
            <div
              className={cn('h-full rounded-full', low ? 'bg-destructive' : disk.percent_free < 30 ? 'bg-warning' : 'bg-primary')}
              style={{ width: `${used}%` }}
            />
          </div>
          <p className="mt-1 flex flex-wrap justify-between gap-x-4 text-muted-foreground">
            <span>
              <strong className="text-foreground">{formatBytes(disk.used_bytes)}</strong> {t('usedOf')}{' '}
              {formatBytes(disk.total_bytes)} ({Math.round(used)} %)
            </span>
            <span><strong className="text-foreground">{formatBytes(disk.free_bytes)}</strong> {t('free')}</span>
          </p>
          {low && (
            <p className="mt-1 flex items-center gap-1.5 text-destructive">
              <TriangleAlert size={14} aria-hidden="true" />{t('storageLow')}
            </p>
          )}
          {!disk.ok && disk.message && <p className="mt-1 text-warning">{disk.message}</p>}
          <p className="mt-1 truncate text-xs text-muted-foreground" title={disk.path}>{disk.path}</p>
        </>
      )}
    </section>
  )
}
