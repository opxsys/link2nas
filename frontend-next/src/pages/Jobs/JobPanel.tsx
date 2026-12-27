import { useEffect } from 'react'
import type { ComponentProps, KeyboardEvent, RefObject } from 'react'
import Modal from '@/components/common/Modal'
import { useI18n } from '@/i18n'
import JobDetailsSheet from './JobDetailsSheet'
import JobDetailsPlaceholder from './JobDetailsPlaceholder'
import type { RealJob } from '@/api/jobs'

type Actions = Pick<ComponentProps<typeof JobDetailsSheet>,
  'actionPending' | 'actionError' | 'onAction' | 'onDeleteRequest' | 'onDismissError'>

interface Props extends Actions {
  /** Room for a column beside the list; otherwise a full-screen window. */
  wide: boolean
  height: number | null
  /** The list has no job to choose from: no column waiting for one. */
  nothingListed: boolean
  selectedJobId: string | null
  job: RealJob | null
  error: string | null
  focus: { ref: RefObject<HTMLDivElement>; onKeyDown: (event: KeyboardEvent) => void }
  onClose: () => void
}

/** Where the selected job's detail shows: always in view, whatever the width. */
export default function JobPanel({ wide, height, nothingListed, selectedJobId, job, error, focus, onClose, ...actions }: Props) {
  const { t } = useI18n()
  const { ref } = focus

  // Another job starts from its top.
  useEffect(() => { if (ref.current) ref.current.scrollTop = 0 }, [ref, selectedJobId])

  const close = wide ? onClose : undefined
  const content = !selectedJobId ? null : job
    ? <JobDetailsSheet key={job.id} job={job} onClose={close} {...actions} />
    : <JobDetailsPlaceholder error={error} onClose={close} />

  if (!wide) return content && <Modal sheet title={t('jobDetails')} onClose={onClose}>{content}</Modal>
  if (nothingListed && !content) return null

  return (
    <aside
      {...focus}
      tabIndex={-1}
      aria-label={t('jobDetails')}
      // It sticks under the top of the scrolling area, which has 16 px of padding.
      style={height ? { maxHeight: height - 32 } : undefined}
      className="sticky top-0 w-[360px] shrink-0 self-start overflow-y-auto rounded-md border border-border bg-card focus:outline-none min-[1440px]:w-[400px] min-[1800px]:w-[460px]"
    >
      {content ?? <p className="p-4 text-sm text-muted-foreground">{t('selectJob')}</p>}
    </aside>
  )
}
