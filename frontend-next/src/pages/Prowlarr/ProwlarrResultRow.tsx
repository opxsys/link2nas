import { Download, Info, Loader2, Magnet, Plus } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { OutcomeDetail, OutcomeStatus } from '@/components/submission/ItemOutcome'
import BreakableName from '@/pages/Jobs/BreakableName'
import { useI18n } from '@/i18n'
import type { ProwlarrSearchResult } from '@/api/prowlarr'
import { formatAge, formatBytes, formatCategories } from './prowlarr.utils'
import type { AddOutcome } from './useProwlarrAdd'

interface Props {
  result: ProwlarrSearchResult
  outcome: AddOutcome | undefined
  onAdd: () => void
}

const BADGE = 'inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-medium'

export default function ProwlarrResultRow({ result, outcome, onAdd }: Props) {
  const { t, lang } = useI18n()
  const categories = formatCategories(result.categories)
  return (
    <tr className="border-t border-border">
      <td className="col-title">
        <p className="font-semibold text-foreground [overflow-wrap:anywhere]"><BreakableName name={result.title} /></p>
        <p className="mt-1 flex flex-wrap items-center gap-1 text-xs">
          {result.has_real_magnet && (
            <span className={`${BADGE} bg-progress-soft text-progress`}><Magnet size={11} aria-hidden="true" />{t('prowlarrMagnet')}</span>
          )}
          {result.has_torrent_download && (
            <span className={`${BADGE} bg-primary-soft text-primary`}><Download size={11} aria-hidden="true" />{t('prowlarrBadgeTorrent')}</span>
          )}
          {result.has_info_url && (
            <span className={`${BADGE} bg-muted text-muted-foreground`}><Info size={11} aria-hidden="true" />{t('prowlarrBadgeInfo')}</span>
          )}
          {categories !== '—' && <span className="text-muted-foreground">{categories}</span>}
        </p>
      </td>
      <td className="col-size text-muted-foreground">{formatBytes(result.size, lang)}</td>
      <td className="col-seeders text-muted-foreground">
        <span className="cell-label">{t('prowlarrResultSeeders')} : </span>{result.seeders ?? '—'}
      </td>
      <td className="col-age text-muted-foreground">
        <span className="cell-label">{t('prowlarrResultAge')} : </span>{formatAge(result.publish_date, t)}
      </td>
      <td className="col-indexer text-muted-foreground">{result.indexer}</td>
      <td className="col-add"><AddCell result={result} outcome={outcome} onAdd={onAdd} /></td>
    </tr>
  )
}

/** The button, then what became of it. Only a refusal can be tried again. */
function AddCell({ result, outcome, onAdd }: Props) {
  const { t } = useI18n()
  const canAdd = result.has_real_magnet || result.has_torrent_download
  const loading = outcome?.state === 'loading'
  return (
    <>
      {outcome && outcome.state !== 'loading' && (
        <div role="status">
          <OutcomeStatus state={outcome.state} />
          <OutcomeDetail item={outcome} />
        </div>
      )}
      {(!outcome || loading || outcome.state === 'refused') && (
        <Button
          size="sm"
          variant="outline"
          className="add-button"
          disabled={loading || !canAdd}
          onClick={onAdd}
          aria-label={`${t('prowlarrResultAddStart')} : ${result.title}`}
        >
          {loading
            ? <Loader2 size={13} className="animate-spin" aria-hidden="true" />
            : <Plus size={13} aria-hidden="true" />}
          {t('prowlarrResultAddStart')}
        </Button>
      )}
      {!canAdd && <p className="mt-1 text-xs text-muted-foreground">{t('prowlarrNoLink')}</p>}
    </>
  )
}
