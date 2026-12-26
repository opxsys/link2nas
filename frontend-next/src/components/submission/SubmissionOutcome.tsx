// What became of each link or file that was sent: created, started, or why not.
import { Button } from '@/components/ui/button'
import BreakableName from '@/pages/Jobs/BreakableName'
import type { ItemState, SubmissionItem } from '@/lib/submission'
import { useI18n, type TranslationKey } from '@/i18n'
import { OutcomeDetail, OutcomeStatus } from './ItemOutcome'

const TOTALS: [TranslationKey, ItemState[]][] = [
  ['sumCreated', ['created', 'notStarted', 'notSent', 'failed']],
  ['sumNotStarted', ['notStarted']],
  ['sumReused', ['reused', 'reusedInactive']],
  ['sumRefused', ['refused']],
  ['sumUnknown', ['unknown']],
]

function Item({ item }: { item: SubmissionItem }) {
  return (
    <li className="px-4 py-3">
      {item.name && (
        <p className="font-semibold text-foreground [overflow-wrap:anywhere]"><BreakableName name={item.name} /></p>
      )}
      <OutcomeStatus state={item.state} />
      <OutcomeDetail item={item} />
    </li>
  )
}

export default function SubmissionOutcome({ items, onDismiss }: { items: SubmissionItem[]; onDismiss: () => void }) {
  const { t } = useI18n()
  const totals = TOTALS
    .map(([label, states]) => ({ label, count: items.filter((item) => states.includes(item.state)).length }))
    .filter((total) => total.count > 0)

  return (
    <section aria-label={t('submissionResult')} className="rounded-md border border-border bg-card">
      <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-2">
        <p className="text-sm font-semibold text-foreground">
          {totals.map(({ label, count }) => `${count} ${t(label)}`).join(', ')}
        </p>
        <Button variant="ghost" size="sm" onClick={onDismiss}>{t('dismiss')}</Button>
      </div>
      <ul className="divide-y divide-border">
        {items.map((item) => <Item key={item.key} item={item} />)}
      </ul>
    </section>
  )
}
