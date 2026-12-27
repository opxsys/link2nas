import { useI18n } from '@/i18n'
import UnavailableState from '@/components/common/UnavailableState'
import CopyButton from './detail/CopyButton'
import { formatBytes } from './jobs.types'
import type { RealJobFile } from '@/api/jobs'

interface JobFilesTableProps {
  files: RealJobFile[]
  onUnrestrictFile?: (fileId: string | number) => void
  fileBusy?: boolean
}

export default function JobFilesTable({ files, onUnrestrictFile, fileBusy }: JobFilesTableProps) {
  const { t, lang } = useI18n()

  if (files.length === 0) {
    return <UnavailableState message={t('noFilesAvailable')} note={t('noFilesNote')} className="py-6" />
  }

  return (
    <ul aria-label={t('tabFiles')} className="divide-y divide-border">
      {files.map((file, index) => {
        const name = file.filename || file.path || `file_${index + 1}`
        const link = file.download_url || file.debrid_link
        const canUnlock = !!onUnrestrictFile && (!!file.debrid_link || !!file.download_url)
        return (
          <li key={String(file.id)} className="flex items-center gap-2 py-1.5 text-sm">
            <div className="min-w-0 flex-1">
              <p className="text-foreground [overflow-wrap:anywhere]">{name}</p>
              <p className="text-xs text-muted-foreground">{formatBytes(file.filesize ?? file.bytes, lang)}</p>
            </div>
            {canUnlock && (
              <button
                type="button"
                onClick={() => onUnrestrictFile(file.id)}
                disabled={fileBusy}
                className="min-h-8 shrink-0 rounded-md px-2 text-xs text-primary hover:bg-accent disabled:opacity-50 pointer-coarse:min-h-11"
                title={file.download_url ? t('regenerateDirectLinkTooltip') : t('generateDirectLinkTooltip')}
              >
                {file.download_url ? t('regenerate') : t('generateLink')}
              </button>
            )}
            {link && <CopyButton text={link} label={`${t('copy')} ${name}`} />}
          </li>
        )
      })}
    </ul>
  )
}
