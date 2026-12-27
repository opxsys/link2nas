import { useState } from 'react'
import { Eye, Loader2, RotateCcw } from 'lucide-react'
import Notice from '@/components/common/Notice'
import ServerError from '@/components/common/ServerError'
import { Button } from '@/components/ui/button'
import { AREA, FIELD } from '@/components/ui/field'
import { formatDate } from '@/lib/formatDate'
import { useI18n } from '@/i18n'
import { cn } from '@/lib/utils'
import type { EmailTemplateState } from './useEmailTemplate'

const LABEL = 'mb-1.5 block text-xs font-medium text-foreground'

export default function AdminEmailTemplateForm({ tpl }: { tpl: EmailTemplateState }) {
  const { t, lang } = useI18n()
  const [confirmReset, setConfirmReset] = useState(false)
  const busy = tpl.saving || tpl.resetting
  const template = tpl.template!

  return (
    <form onSubmit={(e) => { e.preventDefault(); setConfirmReset(false); tpl.save() }} className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
        {template.is_custom
          ? <span className="rounded-full border border-primary/30 bg-primary-soft px-2 py-0.5 text-primary">{t('adminTplCustom')}</span>
          : <span className="rounded-full border border-border bg-muted px-2 py-0.5">{t('adminTplDefault')}</span>}
        {template.updated_at && <span>{t('adminTplLastUpdated')} {formatDate(template.updated_at, lang)}</span>}
      </div>

      {template.available_variables.length > 0 && (
        <div className="rounded-md border border-border bg-muted/30 px-3 py-2">
          <p className="mb-1.5 text-xs font-medium text-foreground">{t('adminTplAvailVars')}</p>
          <div className="flex flex-wrap gap-1.5">
            {template.available_variables.map((v) => (
              <code key={v} className="rounded border border-border bg-background px-1.5 py-0.5 text-xs text-foreground [overflow-wrap:anywhere]">{`{${v}}`}</code>
            ))}
          </div>
        </div>
      )}

      <div>
        <label htmlFor="tpl-subject" className={LABEL}>{t('adminTplSubjectLabel')} <span className="text-destructive">*</span></label>
        <input id="tpl-subject" type="text" className={FIELD} value={tpl.subject} required disabled={busy}
          onChange={(e) => tpl.setSubject(e.target.value)} />
      </div>

      <div>
        <label htmlFor="tpl-body" className={LABEL}>{t('adminTplBodyLabel')} <span className="text-destructive">*</span></label>
        <textarea id="tpl-body" className={cn(AREA, 'font-mono text-xs')} rows={12} value={tpl.body} required disabled={busy}
          onChange={(e) => tpl.setBody(e.target.value)} />
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" size="sm" className="gap-1.5" disabled={busy}>
          {tpl.saving && <Loader2 size={13} className="animate-spin" aria-hidden="true" />}
          {t('adminTplSaveBtn')}
        </Button>
        <Button type="button" size="sm" variant="outline" className="gap-1.5" disabled={busy || tpl.previewing} onClick={tpl.askPreview}>
          {tpl.previewing
            ? <Loader2 size={13} className="animate-spin" aria-hidden="true" />
            : <Eye size={13} aria-hidden="true" />}
          {t('adminTplPreviewTitle')}
        </Button>
        {!confirmReset ? (
          <Button type="button" size="sm" variant="outline" className="gap-1.5" disabled={busy} onClick={() => setConfirmReset(true)}>
            <RotateCcw size={13} aria-hidden="true" />
            {t('adminTplResetBtn')}
          </Button>
        ) : (
          <>
            <Button type="button" size="sm" variant="destructive" className="gap-1.5" disabled={tpl.resetting}
              onClick={async () => { if (await tpl.reset()) setConfirmReset(false) }}>
              {tpl.resetting && <Loader2 size={13} className="animate-spin" aria-hidden="true" />}
              {t('adminTplConfirmReset')}
            </Button>
            <Button type="button" size="sm" variant="outline" disabled={tpl.resetting} onClick={() => setConfirmReset(false)}>
              {t('cancel')}
            </Button>
          </>
        )}
      </div>

      {tpl.refusal && (
        <ServerError raw={tpl.refusal.raw} fallback={t(tpl.refusal.reset ? 'resetFailed' : 'saveFailed')} onDismiss={tpl.clearOutcome} />
      )}
      {tpl.success && <Notice tone="success" text={tpl.success} onDismiss={tpl.clearOutcome} />}
    </form>
  )
}
