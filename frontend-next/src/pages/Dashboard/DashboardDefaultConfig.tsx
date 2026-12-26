// Where new jobs go unless chosen otherwise.
import { Link } from 'react-router-dom'
import { useI18n } from '@/i18n'
import type { ProviderConfig } from '@/api/provider-configs'
import type { DestinationConfig } from '@/api/destination-configs'

interface Props {
  providers: ProviderConfig[] | null
  destinations: DestinationConfig[] | null
  loading: boolean
}


export default function DashboardDefaultConfig({ providers, destinations, loading }: Props) {
  const { t } = useI18n()
  // As job creation does: the first provider will do, a destination only if it is the default.
  const enabled = (providers ?? []).filter((provider) => provider.is_enabled)
  const provider = enabled.find((config) => config.is_default) ?? enabled[0]
  const destination = destinations?.find((config) => config.is_enabled && config.is_default)
  const rows = [
    { label: t('dashDefaultProvider'), value: provider?.name, section: 'providers' },
    { label: t('dashDefaultDestination'), value: destinations && (destination?.name ?? t('linksOnly')), section: 'destinations' },
  ]

  return (
    <dl className="rounded-md border border-border bg-card px-4 py-2 text-sm">
      {rows.map(({ label, value, section }) => (
        <div key={section} className="flex flex-wrap items-center justify-between gap-x-4">
          <dt className="text-muted-foreground">{label}</dt>
          <dd>
            <Link
              to={`/settings?section=${section}`}
              className="inline-flex min-h-8 items-center font-medium text-foreground underline underline-offset-4 hover:no-underline pointer-coarse:min-h-11"
            >
              {loading ? t('loading') : value ?? t('notConfigured')}
            </Link>
          </dd>
        </div>
      ))}
    </dl>
  )
}
