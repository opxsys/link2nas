import { useCallback, useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { getMe } from '@/api/me'
import {
  canAutoSubmit, clearPendingMagnet, getPendingMagnet, magnetDisplayName,
  savePendingMagnet, type PendingMagnet,
} from '@/lib/magnet'
import { submitPendingMagnet } from '@/lib/magnetSubmit'

export type MagnetView =
  | { kind: 'sending' | 'empty' | 'invalid' | 'unknown' | 'auth' }
  | { kind: 'confirm'; name: string | null; account: string }
  | { kind: 'rejected'; message: string }

export function useMagnetSubmit() {
  const navigate = useNavigate()
  const [view, setView] = useState<MagnetView>({ kind: 'sending' })
  const mounted = useRef(true)

  const submit = useCallback(async (pending: PendingMagnet) => {
    setView({ kind: 'sending' })
    const outcome = await submitPendingMagnet(pending)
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
        if (me.force_password_change) return navigate('/settings', { replace: true })

        const shown = { ...pending, presented: true }
        savePendingMagnet(shown)
        if (shown.submitted || canAutoSubmit(shown, me.id)) return void submit(shown)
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
    if (pending) void submit(pending)
    else setView({ kind: 'empty' })
  }

  function ignore() {
    clearPendingMagnet()
    navigate('/jobs', { replace: true })
  }

  return { view, confirm, ignore }
}
