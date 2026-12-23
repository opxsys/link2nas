// Another tab signed in with another account: this one must not mix the two.
import { useEffect } from 'react'
import { getMe } from '@/api/me'

export const TOKEN_KEY = 'link2nas_token'

export function useAccountWatch(userId: string | null, reload: () => void = () => window.location.reload()) {
  useEffect(() => {
    if (userId === null) return
    function onStorage(event: StorageEvent) {
      if (event.key !== TOKEN_KEY && event.key !== null) return
      // A refused token ends in 'auth-expired', handled by the route guard.
      getMe().then((me) => { if (me.id !== userId) reload() }).catch(() => {})
    }
    window.addEventListener('storage', onStorage)
    return () => window.removeEventListener('storage', onStorage)
  }, [userId]) // eslint-disable-line react-hooks/exhaustive-deps
}
