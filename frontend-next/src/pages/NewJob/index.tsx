import { useEffect } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ArrowLeft, Loader2, AlertCircle } from 'lucide-react'
import PageHeader from '@/components/layout/PageHeader'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'
import { useNewJobState } from './useNewJobState'
import NewJobTabs from './NewJobTabs'
import MagnetLinksForm from './MagnetLinksForm'
import TorrentUploadPanel from './TorrentUploadPanel'
import TargetSelectors from '@/components/submission/TargetSelectors'
import SubmissionOutcome from '@/components/submission/SubmissionOutcome'
import AdvancedOptions from './AdvancedOptions'

export default function NewJob() {
  const { t } = useI18n()
  const state = useNewJobState()
  const navigate = useNavigate()

  const noActiveProvider = !state.configsLoading && !state.configsError && state.targets.providers.length === 0

  useEffect(() => {
    if (noActiveProvider) {
      navigate('/jobs', { replace: true, state: { notice: 'no-active-provider' } })
    }
  }, [noActiveProvider, navigate])

  const header = (
    <PageHeader
      title={t('navNewJob')}
      actions={
        <Button variant="outline" size="sm" asChild>
          <Link to="/jobs"><ArrowLeft size={13} className="mr-1.5" />{t('backToJobs')}</Link>
        </Button>
      }
    />
  )

  // Show a neutral loader while: configs are loading, or redirect is pending (prevents form flash)
  if (state.configsLoading || noActiveProvider) {
    return (
      <>
        {header}
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 size={16} className="animate-spin" aria-hidden="true" />
          {t('loading')}
        </div>
      </>
    )
  }

  return (
    <>
      {header}

      <div className={state.result
        ? 'flex flex-col gap-3 xl:flex-row xl:items-start'
        : 'flex max-w-3xl flex-col gap-3'
      }>
        <div className={state.result ? 'w-full min-w-0 xl:max-w-3xl xl:flex-1' : undefined}>
        <SectionCard title={t('submit')} bodyClassName="p-0">
          <NewJobTabs activeTab={state.activeTab} onTabChange={state.setActiveTab} />

          <div className="p-5">
            {state.activeTab === 'magnet' && (
              <MagnetLinksForm value={state.magnetLinks} onChange={state.setMagnetLinks} />
            )}
            {state.activeTab === 'torrent' && (
              <TorrentUploadPanel
                files={state.torrentFiles}
                onFiles={state.setTorrentFiles}
              />
            )}
          </div>

          <div className="border-t border-border p-5">
            {state.configsError ? (
              <div role="alert" className="flex items-start gap-2 text-sm text-destructive">
                <AlertCircle size={14} aria-hidden="true" className="mt-0.5 shrink-0" />{state.configsError}
              </div>
            ) : (
              <TargetSelectors
                providers={state.targets.providers}
                destinations={state.targets.destinations}
                providerId={state.targets.providerId}
                destinationId={state.targets.destinationId}
                linksOnly={state.targets.linksOnly}
                onProviderChange={state.targets.setProviderId}
                onDestinationChange={state.targets.setDestinationId}
                onLinksOnlyChange={state.targets.setLinksOnly}
              />
            )}
          </div>

          <div className="border-t border-border p-5">
            <AdvancedOptions
              open={state.advancedOpen}
              onToggle={() => state.setAdvancedOpen(p => !p)}
            />
          </div>

          {/* On a phone the button stays in reach whatever the length of the form. */}
          <div className="flex items-center justify-between border-t border-border px-5 py-4 max-md:sticky max-md:-bottom-4 max-md:z-10 max-md:rounded-b-lg max-md:bg-card max-md:py-3">
            {state.submitting && (
              <span className="flex items-center gap-2 text-sm text-muted-foreground">
                <Loader2 size={14} className="animate-spin" />
                {state.activeTab === 'torrent' && state.torrentFiles.length > 1
                  ? `${t('loading')} ${state.torrentFiles.length}…`
                  : t('creatingJob')}
              </span>
            )}
            {!state.submitting && <span />}
            <Button onClick={() => void state.handleSubmit()} disabled={!state.canSubmit}>
              {state.activeTab === 'torrent' && state.torrentFiles.length > 1
                ? `${t('create')} ${state.torrentFiles.length} ${t('jobsPlural')}`
                : t('createJob')}
            </Button>
          </div>
        </SectionCard>
        </div>

        {state.result && (
          <div className="w-full xl:sticky xl:top-0 xl:w-[420px] xl:shrink-0">
            <SubmissionOutcome items={state.result} onDismiss={state.dismissResult} />
          </div>
        )}
      </div>
    </>
  )
}
