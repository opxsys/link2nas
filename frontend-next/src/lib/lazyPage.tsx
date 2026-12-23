import { Component, Suspense, lazy } from 'react'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'
import { PageUnavailableError, loadPage } from './chunkRecovery'
import type { ComponentType, ReactNode } from 'react'

function Loading() {
  const { t } = useI18n()
  return <p role="status" className="p-6 text-sm text-muted-foreground">{t('loading')}</p>
}

function Unavailable() {
  const { t } = useI18n()
  return (
    <div role="alert" className="flex flex-col items-start gap-3 p-6 text-sm">
      <p>{t('pageUnavailable')}</p>
      <Button size="sm" onClick={() => window.location.reload()}>{t('pageReload')}</Button>
    </div>
  )
}

/** Only for a page that could not be loaded: other errors behave as before. */
class Boundary extends Component<{ children: ReactNode }, { error: unknown }> {
  state = { error: null as unknown }
  static getDerivedStateFromError(error: unknown) { return { error } }
  render() {
    if (!this.state.error) return this.props.children
    if (this.state.error instanceof PageUnavailableError) return <Unavailable />
    throw this.state.error
  }
}

/** A route whose code is fetched when it is first visited. */
export function lazyPage(load: () => Promise<{ default: ComponentType }>) {
  const Page = lazy(() => loadPage(load))
  return function LazyPage() {
    return <Boundary><Suspense fallback={<Loading />}><Page /></Suspense></Boundary>
  }
}
