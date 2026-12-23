import { useCallback, useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { getMe } from '@/api/me'
import {
  canAutoSubmit, clearPendingMagnet, getPendingMagnet, magnetDisplayName,
  markAuthDetour, savePendingMagnet, type PendingMagnet,
} from '@/lib/magnet'
import { submitPendingMagnet } from '@/lib/magnetSubmit'
import { publishMagnetJob } from '@/lib/magnetChannel'
import { canGoBack } from '@/lib/magnetReturn'

export type MagnetView =
  | { kind: 'sending' | 'returning' | 'empty' | 'invalid' | 'unknown' | 'auth' }
  | { kind: 'confirm'; name: string | null; account: string }
  | { kind: 'rejected'; message: string }

export function useMagnetSubmit() {
  const navigate = useNavigate()
  const [view, setView] = useState<MagnetView>({ kind: 'sending' })
  const mounted = useRef(true)
  const userId = useRef('')

  // 'automatic' is false after a manual confirmation: the page then stays.
  const submit = useCallback(async (pending: PendingMagnet, automatic: boolean) => {
    setView({ kind: 'sending' })
    const outcome = await submitPendingMagnet(pending)
    // The job exists even if this page was left in the meantime.
    if ('jobId' in outcome) publishMagnetJob(userId.current, outcome.jobId)
    if (!mounted.current) return
    switch (outcome.kind) {
      case 'rejected':
        setView({ kind: 'rejected', message: outcome.message })
        break
      case 'auth':
        setView({ kind: 'auth' })
        break
      case 'unknown':
        clearPendingMagnet()
        setView({ kind: 'unknown' })
        break
      default:
        if (automatic && outcome.kind !== 'job-failed' && !outcome.inactive
          && canGoBack(pending, userId.current)) {
          setView({ kind: 'returning' })
          window.history.back()
          return
        }
        navigate('/jobs', {
          replace: true,
          state: { selectedJobId: outcome.jobId, notice: `magnet-${outcome.kind}` },
        })
    }
  }, [navigate])

  useEffect(() => {
    let cancelled = false
    mounted.current = true

    // Fresh identity, not the cached profile: another tab may have changed account.
    getMe()
      .then((me) => {
        if (cancelled) return
        const pending = getPendingMagnet()
        if (!pending) return setView({ kind: 'empty' })
        if (!pending.magnet) {
          clearPendingMagnet()
          return setView({ kind: 'invalid' })
        }
        if (me.force_password_change) {
          markAuthDetour()
          return navigate('/settings', { replace: true })
        }
        userId.current = me.id

        const shown = { ...pending, presented: true }
        savePendingMagnet(shown)
        if (shown.submitted || canAutoSubmit(shown, me.id)) return void submit(shown, true)
        setView({ kind: 'confirm', name: magnetDisplayName(pending.magnet), account: me.email })
      })
      // Nothing was sent: the link stays pending and a reload tries again.
      .catch(() => { if (!cancelled) setView({ kind: 'auth' }) })

    return () => {
      cancelled = true
      mounted.current = false
    }
  }, [navigate, submit])

  function confirm() {
    const pending = getPendingMagnet()
    if (pending) void submit(pending, false)
    else setView({ kind: 'empty' })
  }

  function ignore() {
    clearPendingMagnet()
    navigate('/jobs', { replace: true })
  }

  return { view, confirm, ignore }
}
