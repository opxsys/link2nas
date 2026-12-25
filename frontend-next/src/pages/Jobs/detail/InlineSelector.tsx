import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { FIELD } from '@/components/ui/field'
import { useI18n } from '@/i18n'

interface Props<T> {
  title: string
  items: T[]
  labelFn: (item: T) => string
  onSelect: (item: T) => void
  onCancel: () => void
}

/** Asks which destination or provider before an action that needs one. */
export default function InlineSelector<T extends { id: string }>({ items, title, labelFn, onSelect, onCancel }: Props<T>) {
  const { t } = useI18n()
  const [chosen, setChosen] = useState(items[0]?.id ?? '')
  return (
    <div data-user-input className="rounded-md border border-border bg-muted p-3 text-sm">
      <label className="block">
        <span className="mb-2 block font-semibold text-foreground">{title}</span>
        <select value={chosen} onChange={(e) => setChosen(e.target.value)} className={`${FIELD} mb-2`}>
          {items.map((item) => <option key={item.id} value={item.id}>{labelFn(item)}</option>)}
        </select>
      </label>
      <div className="flex gap-2">
        <Button type="button" size="sm" variant="outline" className="border-primary text-primary"
          onClick={() => { const item = items.find((i) => i.id === chosen); if (item) onSelect(item) }}>
          {t('confirm')}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={onCancel}>{t('cancel')}</Button>
      </div>
    </div>
  )
}
