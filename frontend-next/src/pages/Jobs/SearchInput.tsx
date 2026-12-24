import { useEffect, useRef, useState } from 'react'
import { Search } from 'lucide-react'
import { useI18n } from '@/i18n'

export const SEARCH_DEBOUNCE_MS = 300

/** Sends the text 300 ms after the last keystroke. */
export default function SearchInput({ value, onSearch }: { value: string; onSearch: (text: string) => void }) {
  const { t } = useI18n()
  const [draft, setDraft] = useState(value)
  const sent = useRef(value)
  const send = useRef(onSearch)
  send.current = onSearch

  // The value changed elsewhere: back button, "clear filters".
  useEffect(() => {
    if (value === sent.current) return
    sent.current = value
    setDraft(value)
  }, [value])

  useEffect(() => {
    if (draft === sent.current) return
    const timer = window.setTimeout(() => {
      sent.current = draft
      send.current(draft)
    }, SEARCH_DEBOUNCE_MS)
    return () => window.clearTimeout(timer)
  }, [draft])

  return (
    <div className="relative min-w-[180px] flex-1">
      <Search size={14} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
      <input
        type="search"
        maxLength={500}
        placeholder={t('searchJobsPlaceholder')}
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
        className="h-9 w-full rounded-md border border-input bg-card pl-8 pr-3 text-sm placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-ring pointer-coarse:min-h-11"
        aria-label={t('ariaSearchJobs')}
      />
    </div>
  )
}
