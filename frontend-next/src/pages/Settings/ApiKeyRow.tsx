import { Ban, Trash2, Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import type { UserApiKey } from '@/api/user-api-keys'
import { useI18n } from '@/i18n'
import { formatDate } from '@/lib/formatDate'
import RowAction, { ROW_ACTIONS } from './RowAction'

interface Props {
  item: UserApiKey
  acting: boolean
  confirming: 'revoke' | 'delete' | null
  onAsk: (action: 'revoke' | 'delete') => void
  onConfirm: () => void
  onCancel: () => void
}

export default function ApiKeyRow({ item, acting, confirming, onAsk, onConfirm, onCancel }: Props) {
  const { t, lang } = useI18n()
  return (
    <li className="flex flex-wrap items-start gap-x-3 gap-y-2 px-4 py-3">
      <div className="min-w-0 grow">
        <p className="flex flex-wrap items-center gap-1.5">
          <span className="break-words text-sm font-medium text-foreground">{item.name}</span>
          {item.is_active
            ? <span className="rounded-full bg-success-soft px-2 py-0.5 text-xs font-medium text-success">{t('badgeActive')}</span>
            : <span className="rounded-full bg-muted px-2 py-0.5 text-xs font-medium text-muted-foreground">{t('badgeRevoked')}</span>}
        </p>
        <p className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
          <code className="rounded bg-muted px-2 py-0.5">{item.key_prefix}…</code>
          {item.scopes.map((scope) => <span key={scope} className="rounded-full bg-muted px-2 py-0.5">{scope}</span>)}
        </p>
        <dl className="mt-1 flex flex-wrap gap-x-4 gap-y-0.5 text-xs text-muted-foreground">
          <div className="flex gap-1"><dt>{t('colCreated')}</dt><dd className="tabular-nums text-foreground">{formatDate(item.created_at, lang) ?? '—'}</dd></div>
          <div className="flex gap-1"><dt>{t('colLastUsed')}</dt><dd className="tabular-nums text-foreground">{formatDate(item.last_used_at, lang) ?? '—'}</dd></div>
        </dl>
      </div>

      <div className={ROW_ACTIONS}>
        {acting ? (
          <Loader2 size={14} className="animate-spin text-muted-foreground" aria-hidden="true" />
        ) : confirming ? (
          <>
            <span className="px-2.5 text-xs text-foreground">{confirming === 'revoke' ? t('confirmRevoke') : t('confirmDeleteKey')}</span>
            <Button size="sm" variant="destructive" onClick={onConfirm}>{t('yes')}</Button>
            <Button size="sm" variant="outline" onClick={onCancel}>{t('cancel')}</Button>
          </>
        ) : item.is_active ? (
          <RowAction icon={Ban} label={t('btnRevoke')} aria-label={`${t('btnRevoke')} ${item.name}`} onClick={() => onAsk('revoke')} />
        ) : (
          <RowAction icon={Trash2} label={t('delete')} danger aria-label={`${t('delete')} ${item.name}`} onClick={() => onAsk('delete')} />
        )}
      </div>
    </li>
  )
}
