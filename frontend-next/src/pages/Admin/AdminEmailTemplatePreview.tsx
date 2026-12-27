import { Loader2 } from 'lucide-react'
import type { EmailTemplatePreview } from '@/api/admin-email-templates'
import ServerError from '@/components/common/ServerError'
import DismissButton from '@/components/common/DismissButton'
import { useI18n } from '@/i18n'

interface Props {
  preview: EmailTemplatePreview | null
  loading: boolean
  error: string | null
  onDismiss: () => void
}

export default function AdminEmailTemplatePreview({ preview, loading, error, onDismiss }: Props) {
  const { t } = useI18n()
  return (
    <div className="rounded-lg border border-border bg-card shadow-sm">
      <div className="flex items-center justify-between border-b border-border px-4 py-3">
        <h3 className="text-sm font-semibold text-foreground">{t('adminTplPreviewTitle')}</h3>
        <DismissButton onClick={onDismiss} />
      </div>

      <div className="flex flex-col gap-3 p-4">
        {loading && (
          <div className="flex items-center gap-2 py-4 text-sm text-muted-foreground">
            <Loader2 size={14} className="animate-spin" aria-hidden="true" />
            {t('adminTplGenerating')}
          </div>
        )}

        {error !== null && <ServerError raw={error} fallback={t('previewFailed')} />}

        {!loading && preview && (
          <>
            <div>
              <p className="mb-1 text-xs font-medium text-foreground">{t('adminTplSubjectLabel')}</p>
              <p className="break-words rounded-md border border-border bg-muted/30 px-3 py-2 text-sm text-foreground">
                {preview.subject}
              </p>
            </div>

            <div>
              <p className="mb-1 text-xs font-medium text-foreground">{t('adminTplBodyLabel')}</p>
              <pre tabIndex={0} className="max-h-96 overflow-auto whitespace-pre-wrap break-words rounded-md border border-border bg-muted/30 px-3 py-2 font-mono text-xs text-foreground">
                {preview.body}
              </pre>
            </div>

            {Object.keys(preview.sample_values).length > 0 && (
              <div>
                <p className="mb-1.5 text-xs font-medium text-foreground">{t('adminTplSampleValues')}</p>
                <div className="flex flex-col gap-1">
                  {Object.entries(preview.sample_values).map(([k, v]) => (
                    <div key={k} className="flex gap-2 text-xs text-muted-foreground">
                      <code className="shrink-0 font-mono text-foreground">{`{${k}}`}</code>
                      <span className="min-w-0 [overflow-wrap:anywhere]">{v}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  )
}
