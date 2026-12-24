import { Link } from 'react-router-dom'
import PageHeader from '@/components/layout/PageHeader'
import { buttonVariants } from '@/components/ui/button'
import { resolveHomePath, useIntegrationSettings } from '@/lib/useIntegrationSettings'
import { useI18n } from '@/i18n'

/** Signed in, at an address that matches no page. */
export default function NotFound() {
  const { settings } = useIntegrationSettings()
  const { t } = useI18n()

  return (
    <>
      <PageHeader title={t('notFoundTitle')} description={t('notFoundDesc')} />
      <Link to={resolveHomePath(settings)} className={buttonVariants({ variant: 'outline' })}>
        {t('backHome')}
      </Link>
    </>
  )
}
