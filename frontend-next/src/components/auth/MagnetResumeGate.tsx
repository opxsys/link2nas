import { useEffect } from 'react'
import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { useMe } from '@/lib/useMe'
import { getPendingMagnet, rememberUser, MAGNET_PATH } from '@/lib/magnet'

// Behind ProtectedRoute: brings the user back to a magnet link received before
// sign-in (or before a forced password change).
export default function MagnetResumeGate() {
  const { me, loading } = useMe()
  const { pathname } = useLocation()

  useEffect(() => {
    if (me) rememberUser(me.id)
  }, [me])

  const pending = getPendingMagnet()
  if (pending && !pending.presented && pathname !== MAGNET_PATH) {
    if (loading) return null
    if (me && !me.force_password_change) return <Navigate to={MAGNET_PATH} replace />
  }

  return <Outlet />
}
