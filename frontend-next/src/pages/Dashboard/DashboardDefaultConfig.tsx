import { Cloud, FolderOutput, Link } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { useI18n } from '@/i18n'
import type { ProviderConfig } from '@/api/provider-configs'
import type { DestinationConfig } from '@/api/destination-configs'

interface Props {
  providers: ProviderConfig[] | null
  destinations: DestinationConfig[] | null
  loading: boolean
}

function providerDisplayName(providers: ProviderConfig[]): string | null {
  const enabled = providers.filter(p => p.is_enabled)
  return (enabled.find(p => p.is_default) ?? enabled[0])?.name ?? null
}

function destinationDisplayName(destinations: DestinationConfig[]): string | null {
  const enabled = destinations.filter(d => d.is_enabled)
  return (enabled.find(d => d.is_default) ?? enabled[0])?.name ?? null
}

export default function DashboardDefaultConfig({ providers, destinations, loading }: Props) {
  const { t } = useI18n()
  const providerName    = providers    ? providerDisplayName(providers)       : null
  const destinationName = destinations ? destinationDisplayName(destinations) : null
  const linksOnly       = destinations !== null && destinations.filter(d => d.is_enabled).length === 0

  return (
    <SectionCard title={t('dashDefaultConfig')}>
      <dl className="space-y-4">
        <div className="relative min-w-0 pl-11">
          <dt className="text-xs text-muted-foreground">
            <span className="absolute left-0 top-1/2 flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded-md bg-muted text-muted-foreground">
              <Cloud size={15} aria-hidden="true" />
            </span>
            {t('dashDefaultProvider')}
          </dt>
          <dd className="truncate text-sm font-medium text-foreground">
            {loading ? (
              <span className="italic text-muted-foreground">{t('loading')}</span>
            ) : providerName ? (
              providerName
            ) : (
              <span className="italic text-muted-foreground">{t('notConfigured')}</span>
            )}
          </dd>
        </div>

        <div className="relative min-w-0 pl-11">
          <dt className="text-xs text-muted-foreground">
            <span className="absolute left-0 top-1/2 flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded-md bg-muted text-muted-foreground">
              {linksOnly ? <Link size={15} aria-hidden="true" /> : <FolderOutput size={15} aria-hidden="true" />}
            </span>
            {t('dashDefaultDestination')}
          </dt>
          <dd className="truncate text-sm font-medium text-foreground">
            {loading ? (
              <span className="italic text-muted-foreground">{t('loading')}</span>
            ) : linksOnly ? (
              <span className="text-primary">{t('linksOnlyNoDestination')}</span>
            ) : destinationName ? (
              destinationName
            ) : (
              <span className="italic text-muted-foreground">{t('notConfigured')}</span>
            )}
          </dd>
        </div>
      </dl>
    </SectionCard>
  )
}
