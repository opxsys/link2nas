import { CheckCircle2, Info } from 'lucide-react'
import type { ProwlarrMeState } from '@/api/prowlarr'
import { useI18n } from '@/i18n'

/** Which Prowlarr settings the search will use. */
export default function EffectiveSourceBadge({ meState }: { meState: ProwlarrMeState | null }) {
  const { t } = useI18n()
  if (!meState) return null

  const source = meState.effective_config_source
  const available = meState.search_available

  if (source === 'none' || !available) {
    return (
      <div className="flex items-start gap-2 rounded-md border border-warning/30 bg-warning-soft p-3 text-xs text-warning">
        <Info size={13} className="mt-0.5 shrink-0" aria-hidden="true" />
        <span>{t('prowlarrApiSourceNone')}</span>
      </div>
    )
  }

  if (source === 'global') {
    return (
      <div className="flex items-start gap-2 rounded-md border border-primary/30 bg-primary-soft p-3 text-xs text-primary">
        <Info size={13} className="mt-0.5 shrink-0" aria-hidden="true" />
        <span>{t('prowlarrApiSourceGlobal')}</span>
      </div>
    )
  }

  return (
    <div className="flex items-start gap-2 rounded-md border border-success/30 bg-success-soft p-3 text-xs text-success">
      <CheckCircle2 size={13} className="mt-0.5 shrink-0" aria-hidden="true" />
      <span>{t('prowlarrApiSourceUser')}</span>
    </div>
  )
}
