import { useState } from 'react'
import type { FormEvent } from 'react'
import { Bookmark, X, Plus } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { FIELD } from '@/components/ui/field'
import { useI18n } from '@/i18n'
import { cn } from '@/lib/utils'
import type { SavedSearch } from './prowlarr.types'

interface Props {
  saved: SavedSearch[]
  onLoad: (s: SavedSearch) => void
  onDelete: (id: string) => void
  onSave: (name: string) => void
}

const CHIP = 'inline-flex min-h-8 items-center justify-center hover:bg-muted focus-visible:outline focus-visible:outline-2 focus-visible:outline-ring pointer-coarse:min-h-11 pointer-coarse:min-w-11'

export default function ProwlarrSavedSearches({ saved, onLoad, onDelete, onSave }: Props) {
  const { t } = useI18n()
  const [adding, setAdding] = useState(false)
  const [name, setName] = useState('')

  function handleSave(e: FormEvent) {
    e.preventDefault()
    const n = name.trim()
    if (n) {
      onSave(n)
      setName('')
      setAdding(false)
    }
  }

  function handleCancel() {
    setAdding(false)
    setName('')
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
        <Bookmark size={12} aria-hidden="true" />
        {t('prowlarrSavedLabel')}
      </span>

      {saved.map((s) => (
        <div key={s.id} className="inline-flex max-w-full items-stretch overflow-hidden rounded-md border border-border text-xs">
          <button type="button" onClick={() => onLoad(s)} className={cn(CHIP, 'min-w-0 px-2.5 text-foreground [overflow-wrap:anywhere]')}>
            {s.name}
          </button>
          <button
            type="button"
            onClick={() => onDelete(s.id)}
            aria-label={`${t('prowlarrDeleteSaved')} : ${s.name}`}
            className={cn(CHIP, 'min-w-8 shrink-0 border-l border-border text-muted-foreground hover:text-destructive')}
          >
            <X size={12} aria-hidden="true" />
          </button>
        </div>
      ))}

      {adding ? (
        <form onSubmit={handleSave} className="flex flex-wrap items-center gap-1">
          <input
            autoFocus
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t('prowlarrSaveSearchName')}
            aria-label={t('prowlarrSaveSearchName')}
            className={cn(FIELD, 'w-48 max-w-full')}
          />
          <Button type="submit" size="sm" variant="outline" disabled={!name.trim()}>{t('prowlarrSaveSearchConfirm')}</Button>
          <Button type="button" size="sm" variant="ghost" onClick={handleCancel}>{t('cancel')}</Button>
        </form>
      ) : (
        <Button type="button" size="sm" variant="outline" onClick={() => setAdding(true)}>
          <Plus size={12} aria-hidden="true" />
          {t('prowlarrSaveSearchBtn')}
        </Button>
      )}
    </div>
  )
}
