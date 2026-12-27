import { useState } from 'react'
import { CheckCircle2, Copy } from 'lucide-react'
import { copyText } from '@/lib/copyText'
import { useI18n } from '@/i18n'

/** A value to type into another service: selectable, with a copy button. */
export default function CopyValue({ label, value }: { label: string; value: string }) {
  const { t } = useI18n()
  const [done, setDone] = useState(false)

  async function copy() {
    if (!(await copyText(value))) return
    setDone(true)
    setTimeout(() => setDone(false), 2000)
  }

  return (
    <div>
      <p className="text-xs font-medium text-muted-foreground">{label}</p>
      <div className="mt-1 flex items-center gap-2 rounded-md border border-border bg-background px-2.5 py-1">
        <code className="min-w-0 flex-1 select-all whitespace-pre-wrap break-all font-mono text-xs leading-relaxed text-foreground">
          {value}
        </code>
        <button
          type="button"
          onClick={copy}
          aria-label={`${done ? t('copied') : t('copy')} : ${label}`}
          className="inline-flex min-h-8 min-w-8 shrink-0 items-center justify-center rounded text-muted-foreground hover:text-foreground focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring pointer-coarse:min-h-11 pointer-coarse:min-w-11"
        >
          {done
            ? <CheckCircle2 size={14} className="text-success" aria-hidden="true" />
            : <Copy size={14} aria-hidden="true" />}
        </button>
      </div>
    </div>
  )
}
