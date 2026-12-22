// Tells the other Link2NAS tabs of this origin that a magnet job exists.
// Only identifiers travel on the channel: never a link, a token or a key.
import { useEffect, useRef } from 'react'
import { getMe } from '@/api/me'

const CHANNEL = 'link2nas-magnet'

interface JobMessage {
  type: 'magnet-job'
  userId: string
  jobId: string
}

export function publishMagnetJob(userId: string, jobId: string): void {
  if (typeof BroadcastChannel === 'undefined') return
  const channel = new BroadcastChannel(CHANNEL)
  channel.postMessage({ type: 'magnet-job', userId, jobId } satisfies JobMessage)
  channel.close()
}

/** Calls onJob for jobs created by the user currently signed in. */
export function useMagnetJobs(onJob: (jobId: string) => void): void {
  const handler = useRef(onJob)
  handler.current = onJob

  useEffect(() => {
    if (typeof BroadcastChannel === 'undefined') return
    const channel = new BroadcastChannel(CHANNEL)
    let active = true
    channel.onmessage = ({ data }: MessageEvent<Partial<JobMessage> | null>) => {
      if (data?.type !== 'magnet-job' || typeof data.jobId !== 'string') return
      const { userId, jobId } = data
      // Fresh identity: the tab may show an account that has since changed.
      getMe()
        .then((me) => { if (active && me.id === userId) handler.current(jobId) })
        .catch(() => {})
    }
    return () => {
      active = false
      channel.close()
    }
  }, [])
}

/** True while selecting another job would discard something the user is doing. */
export function isUserBusy(): boolean {
  return !!document.activeElement?.matches('input, textarea, select, [contenteditable="true"]')
    || !!document.querySelector('[role="dialog"], [data-user-input]')
}
