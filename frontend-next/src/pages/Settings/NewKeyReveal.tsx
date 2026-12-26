import { useState } from 'react'
import { Copy, CheckCircle2, AlertTriangle, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'

interface Props {
  keyName: string
  rawKey: string
  onDismiss: () => void
}

export default function NewKeyReveal({ keyName, rawKey, onDismiss }: Props) {
  const { t } = useI18n()
  const [copied, setCopied] = useState(false)
  const [copyFailed, setCopyFailed] = useState(false)

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(rawKey)
      setCopied(true)
      setCopyFailed(false)
      setTimeout(() => setCopied(false), 2000)
    } catch {
      setCopyFailed(true)
      setTimeout(() => setCopyFailed(false), 4000)
    }
  }

  return (
    <div className="rounded-lg border border-warning/30 bg-warning-soft p-4">
      <div className="mb-3 flex items-start justify-between gap-3">
        <div className="flex items-center gap-2">
          <AlertTriangle size={15} className="shrink-0 text-warning" aria-hidden="true" />
          <p className="text-sm font-semibold text-warning">
            {t('newKeyTitle')}
          </p>
        </div>
        <button
          type="button"
          onClick={onDismiss}
          aria-label={t('dismiss')}
          className="inline-flex shrink-0 items-center justify-center rounded p-0.5 text-warning hover:bg-warning/20 pointer-coarse:min-h-11 pointer-coarse:min-w-11"
        >
          <X size={14} aria-hidden="true" />
        </button>
      </div>

      <p className="mb-3 text-xs text-warning">
        {t('newKeyNotePre')} <strong>{keyName}</strong> {t('newKeyNotePost')}
      </p>

      <div className="flex flex-wrap items-center gap-2">
        <code className="min-w-0 grow basis-48 break-all rounded border border-warning/30 bg-card px-3 py-2 text-xs font-mono text-foreground">
          {rawKey}
        </code>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={handleCopy}
          className="shrink-0 border-warning/30 bg-card text-warning hover:bg-warning-soft"
        >
          {copied
            ? <><CheckCircle2 size={13} className="mr-1.5" aria-hidden="true" />{t('copied')}</>
            : <><Copy size={13} className="mr-1.5" aria-hidden="true" />{t('copy')}</>
          }
        </Button>
      </div>

      {copyFailed && (
        <p className="mt-2 text-xs text-warning">
          {t('copyFailed')}
        </p>
      )}
    </div>
  )
}
