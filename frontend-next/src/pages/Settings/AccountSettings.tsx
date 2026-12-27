import { useState, useEffect } from 'react'
import { Loader2, AlertCircle } from 'lucide-react'
import { getMe } from '@/api/me'
import type { MeProfile } from '@/api/me'
import { useErrorText } from '@/lib/serverMessages/useErrorText'
import { useI18n } from '@/i18n'
import AccountProfileCard from './AccountProfileCard'
import AccountPasswordCard from './AccountPasswordCard'
import AccountHomePageCard from './AccountHomePageCard'

export default function AccountSettings() {
  const [me, setMe] = useState<MeProfile | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const { t } = useI18n()
  const errorText = useErrorText()

  useEffect(() => {
    let cancelled = false
    getMe()
      .then((data) => { if (!cancelled) setMe(data) })
      .catch((err) => {
        if (!cancelled)
          setError(errorText(err, t('accountLoadFailed')))
      })
      .finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
  }, [t])

  if (loading) {
    return (
      <div className="flex items-center gap-2 py-10 text-sm text-muted-foreground">
        <Loader2 size={16} className="animate-spin" aria-hidden="true" />
        {t('loadingAccount')}
      </div>
    )
  }

  if (error || !me) {
    return (
      <div className="flex items-start gap-3 rounded-md border border-destructive/30 bg-destructive-soft px-4 py-3 text-sm text-destructive">
        <AlertCircle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
        {error ?? t('accountUnavailable')}
      </div>
    )
  }

  return (
    <div className="flex flex-col gap-6">
      <AccountProfileCard me={me} onUpdate={setMe} />
      <AccountPasswordCard singleUserMode={me.single_user_mode} />
      <AccountHomePageCard />
    </div>
  )
}
