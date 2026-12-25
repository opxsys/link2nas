import { Copy, Link as LinkIcon, Loader2, Unlock } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'
import CopyButton, { ICON_BUTTON } from './CopyButton'
import type { JobActionPayload } from '../jobActions'
import type { RealJob } from '@/api/jobs'

interface Props {
  job: RealJob
  links: string[]
  busy: boolean
  onAction: (action: string, jobId: string, payload?: JobActionPayload) => Promise<void>
}

const ITEM = 'flex items-center gap-2 rounded-md border border-border bg-muted px-3 py-1.5'

export default function LinksTab({ job, links, busy, onAction }: Props) {
  const { t } = useI18n()
  if (links.length === 0) return <p className="text-sm text-muted-foreground">{t('noLinksAvailable')}</p>
  const unlockable = ['downloaded', 'ready', 'completed', 'partially_ready'].includes(job.status)

  return (
    <>
      {links.length > 1 && (
        <div className="flex justify-end">
          <Button type="button" variant="outline" size="sm"
            onClick={() => void navigator.clipboard.writeText(links.join('\n')).catch(() => undefined)}>
            <Copy size={13} aria-hidden="true" /> {t('copyAll')} {links.length} {t('links')}
          </Button>
        </div>
      )}
      <ul className="flex flex-col gap-2">
        {job.output_mode === 'per_file'
          ? job.output_links.filter((l) => !!l.url).map((l, i) => {
              const url = l.url as string
              const filename = l.filename || `${t('colFile')} ${i + 1}`
              return (
                <li key={l.file_id ?? i} className={ITEM}>
                  <div className="min-w-0 flex-1">
                    <p className="text-sm font-semibold text-foreground [overflow-wrap:anywhere]">{filename}</p>
                    <p className="truncate text-xs text-muted-foreground" title={url}>{url}</p>
                  </div>
                  {!!l.file_id && unlockable && (
                    <button type="button" disabled={busy} className={ICON_BUTTON}
                      onClick={() => void onAction('unrestrict_file', job.id, { file_id: l.file_id })}
                      title={t('regenerateFileLink')} aria-label={`${t('regenerate')} ${filename}`}>
                      {busy ? <Loader2 size={14} className="animate-spin" aria-hidden="true" /> : <Unlock size={14} aria-hidden="true" />}
                    </button>
                  )}
                  <CopyButton text={url} label={`${t('copy')} ${filename}`} />
                </li>
              )
            })
          : links.map((url, i) => (
              <li key={i} className={ITEM}>
                <LinkIcon size={13} className="shrink-0 text-muted-foreground" aria-hidden="true" />
                <span className="min-w-0 flex-1 truncate text-sm text-foreground" title={url}>{url}</span>
                <CopyButton text={url} label={t('copy')} />
              </li>
            ))}
      </ul>
    </>
  )
}
