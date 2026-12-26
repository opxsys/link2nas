import { useState, useEffect, useCallback } from 'react'
import { Copy, Check, Trash2, Loader2, AlertCircle, File, ExternalLink } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { getPublicSpace } from '@/api/user-space'
import { ApiError } from '@/api/client'
import type { PublicSpace } from '@/api/user-space'
import { useI18n } from '@/i18n'
import UserSpaceCleanupModal from './UserSpaceCleanupModal'

function formatBytes(bytes: number): string {
  if (bytes < 1024)            return `${bytes} B`
  if (bytes < 1024 * 1024)    return `${(bytes / 1024).toFixed(1)} KB`
  if (bytes < 1024 ** 3)      return `${(bytes / 1024 ** 2).toFixed(1)} MB`
  return `${(bytes / 1024 ** 3).toFixed(2)} GB`
}

export default function UserSpaceSettings() {
  const { t } = useI18n()
  const [space, setSpace] = useState<PublicSpace | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const [copyFailed, setCopyFailed] = useState(false)
  const [showCleanup, setShowCleanup] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      setSpace(await getPublicSpace())
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('spaceLoadFailed'))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => { load() }, [load])

  async function copyUrl() {
    if (!space?.url) return
    // There is no clipboard on a plain HTTP address: the address stays selectable.
    try {
      await navigator.clipboard.writeText(space.url)
      setCopyFailed(false)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch {
      setCopyFailed(true)
    }
  }

  if (loading) {
    return (
      <div className="flex items-center gap-2 py-10 text-sm text-muted-foreground">
        <Loader2 size={16} className="animate-spin" aria-hidden="true" />
        {t('loadingSpace')}
      </div>
    )
  }

  if (error || !space) {
    return (
      <div className="flex items-start gap-3 rounded-md border border-destructive/30 bg-destructive-soft px-4 py-3 text-sm text-destructive">
        <AlertCircle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
        {error ?? t('spaceUnavailable')}
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-6">
      <SectionCard
        title={t('sectionMySpace')}
        description={t('mySpaceDesc')}
        actions={
          space.file_count > 0 ? (
            <Button
              variant="outline" size="sm"
              className="border-destructive/50 text-destructive hover:bg-destructive/10"
              onClick={() => setShowCleanup(true)}
            >
              <Trash2 size={13} aria-hidden="true" /> {t('cleanUp')}
            </Button>
          ) : undefined
        }
      >
        <div className="flex flex-col gap-4">
          <div>
            <p className="mb-1.5 text-xs font-medium text-foreground">{t('publicUrl')}</p>
            <div className="flex flex-wrap items-center gap-2">
              <code className="min-w-0 grow basis-48 break-all rounded bg-muted px-3 py-2 font-mono text-xs text-foreground">
                {space.url}
              </code>
              <Button variant="outline" size="icon" className="h-8 w-8 shrink-0"
                onClick={copyUrl} aria-label={t('ariaCopyPublicUrl')}>
                {copied
                  ? <Check size={13} className="text-success" aria-hidden="true" />
                  : <Copy size={13} aria-hidden="true" />}
              </Button>
              <Button variant="outline" size="icon" className="h-8 w-8 shrink-0"
                disabled={!space.url}
                onClick={() => window.open(space.url, '_blank', 'noopener,noreferrer')}
                aria-label={t('ariaOpenPublicUrl')}>
                <ExternalLink size={13} aria-hidden="true" />
              </Button>
            </div>
            {copyFailed && <p role="alert" className="mt-1.5 text-xs text-destructive">{t('copyFailed')}</p>}
          </div>

          <div className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
            <p>
              <span className="text-muted-foreground">{t('labelFiles')} </span>
              <span className="font-medium text-foreground">{space.file_count}</span>
            </p>
            <p>
              <span className="text-muted-foreground">{t('labelTotalSize')} </span>
              <span className="font-medium text-foreground">{formatBytes(space.total_size_bytes)}</span>
            </p>
          </div>
        </div>
      </SectionCard>

      {space.files.length > 0 && (
        <SectionCard title={t('sectionFiles')}>
          <ul className="divide-y divide-border">
            {space.files.map((file) => (
              <li key={file.relative_path} className="flex items-center gap-3 py-2.5">
                <File size={13} className="shrink-0 text-muted-foreground" aria-hidden="true" />
                <span className="min-w-0 flex-1 break-all font-mono text-xs text-foreground">
                  {file.relative_path}
                </span>
                <span className="shrink-0 text-xs text-muted-foreground">
                  {formatBytes(file.size_bytes)}
                </span>
              </li>
            ))}
          </ul>
        </SectionCard>
      )}

      {showCleanup && (
        <UserSpaceCleanupModal
          fileCount={space.file_count}
          onClose={() => setShowCleanup(false)}
          onCleaned={load}
        />
      )}
    </div>
  )
}
