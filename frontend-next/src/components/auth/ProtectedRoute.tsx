import { useState, useEffect } from 'react'
import { Navigate, Outlet } from 'react-router-dom'
import { getMe } from '@/api/me'
import { clearToken, getStoredToken } from '@/api/auth'
import { invalidateMe } from '@/lib/useMe'
import { markAuthDetour } from '@/lib/magnet'
import { useAccountWatch } from '@/lib/useAccountWatch'
import { useActivityHeartbeat } from '@/lib/sessionActivity'
import { usePoller } from '@/lib/polling/usePoller'
import { ApiError } from '@/api/client'
import { useI18n } from '@/i18n'

type AuthState = 'checking' | 'ok' | 'rejected'

export default function ProtectedRoute() {
  // Always start in 'checking' so that single-user mode (no token required)
  // can authenticate via GET /me without a stored token.
  const [authState, setAuthState] = useState<AuthState>('checking')
  const { t } = useI18n()
  const [userId, setUserId] = useState<string | null>(null)
  useAccountWatch(userId)
  useActivityHeartbeat(authState === 'ok')

  // Validate the stored token by calling /api/v2/me on mount. Only a refusal
  // signs out: a lost network or a server error keeps the session and retries.
  const [unreachable, setUnreachable] = useState(false)
  usePoller(async () => {
    try {
      const me = await getMe()
      setUserId(me?.id ?? null)
      setAuthState('ok')
    } catch (err) {
      const refused = err instanceof ApiError && (err.status === 401 || err.status === 403)
      if (!refused) {
        setUnreachable(true)
        throw err
      }
      markAuthDetour()
      clearToken()
      invalidateMe()
      setAuthState('rejected')
    }
    return { active: false }
  }, authState === 'checking' ? 'session' : null)

  // Also react to auth-expired events fired by client.ts for any later API call.
  useEffect(() => {
    function onExpired() {
      markAuthDetour()
      invalidateMe()
      setAuthState('rejected')
    }
    window.addEventListener('auth-expired', onExpired)
    return () => window.removeEventListener('auth-expired', onExpired)
  }, [])

  if (authState === 'rejected') return <Navigate to="/login" replace />
  if (authState === 'checking') {
    return unreachable
      ? <p role="status" className="p-6 text-sm text-muted-foreground">{t('serverUnreachable')}</p>
      : null
  }
  return <Outlet />
}
