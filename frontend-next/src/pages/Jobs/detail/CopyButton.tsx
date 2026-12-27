import { useState } from 'react'
import { CheckCircle2, Copy } from 'lucide-react'
import { useI18n } from '@/i18n'
import { copyText } from '@/lib/copyText'

export const ICON_BUTTON =
  'inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-primary disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring pointer-coarse:h-11 pointer-coarse:w-11'

export default function CopyButton({ text, label }: { text: string; label: string }) {
  const { t } = useI18n()
  const [done, setDone] = useState(false)

  async function copy() {
    if (!(await copyText(text))) return
    setDone(true)
    setTimeout(() => setDone(false), 2000)
  }

  return (
    <button type="button" onClick={() => void copy()} className={ICON_BUTTON} aria-label={label} title={t('copy')}>
      {done
        ? <CheckCircle2 size={14} className="text-success" aria-hidden="true" />
        : <Copy size={14} aria-hidden="true" />}
    </button>
  )
}
