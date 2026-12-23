import { useCallback, useEffect, useRef } from 'react'
import { createPoller } from './poller'
import type { PollReason, PollTask } from './poller'

/** Polls while mounted; a new key starts over, null waits. */
export function usePoller(task: PollTask, key: string | null) {
  const latest = useRef(task)
  latest.current = task
  const poller = useRef<ReturnType<typeof createPoller> | null>(null)

  useEffect(() => {
    if (key === null) return
    const created = createPoller((signal, reason) => latest.current(signal, reason))
    poller.current = created
    void created.run('start')
    return () => {
      created.stop()
      poller.current = null
    }
  }, [key])

  return useCallback((reason: PollReason) => poller.current?.run(reason) ?? Promise.resolve(), [])
}
