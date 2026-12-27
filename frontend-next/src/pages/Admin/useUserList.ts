// The accounts, and what is done to them from the list.
import { useCallback, useEffect, useState } from 'react'
import {
  createInvitationLink, createResetLink, disableUser, enableUser, listUsers, sendInvitationEmail, sendResetEmail,
  verifyUserEmail,
} from '@/api/admin-users'
import { useSay } from '@/lib/serverMessages/useSay'
import { copyText } from '@/lib/copyText'
import { useI18n } from '@/i18n'
import type { RealUser } from './admin.types'
import type { UserAction } from './userActions'

export interface UserBanner {
  ok: boolean
  text: string
  detail?: string
  detailLabel?: string
  /** A link to hand over, shown whether or not it could be copied. */
  url?: string
}

export function useUserList() {
  const { t } = useI18n()
  const say = useSay()
  const [users, setUsers] = useState<RealUser[]>([])
  const [loading, setLoading] = useState(true)
  const [fetchError, setFetchError] = useState<string | null>(null)
  const [actingId, setActingId] = useState<string | null>(null)
  const [banner, setBanner] = useState<UserBanner | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setFetchError(null)
    try {
      setUsers(await listUsers())
    } catch (err) {
      setFetchError(err instanceof Error ? err.message : t('adminLoadUsersFailed'))
    } finally {
      setLoading(false)
    }
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => { load() }, [load])

  const replace = (updated: RealUser) =>
    setUsers((list) => list.map((user) => (user.id === updated.id ? updated : user)))

  /** Shows a link to give to the person, copied when the browser allows it. */
  async function handOver(url: string, created = '') {
    const copied = await copyText(url)
    setBanner({ ok: true, text: `${created}${created && ' '}${t(copied ? 'adminLinkCopied' : 'adminLinkShown')}`, url })
  }

  async function sent(request: Promise<{ ok: boolean; message?: string; error?: string }>) {
    const answer = await request
    const said = say(answer.message ?? answer.error ?? '', t(answer.ok ? 'adminDone' : 'adminActionFailed'))
    setBanner({ ok: answer.ok, ...said })
  }

  async function run(user: RealUser, action: Exclude<UserAction, 'delete'>) {
    setActingId(user.id)
    setBanner(null)
    try {
      if (action === 'enable') replace(await enableUser(user.id))
      else if (action === 'disable') replace(await disableUser(user.id))
      else if (action === 'verifyEmail') replace(await verifyUserEmail(user.id))
      else if (action === 'invitationLink') await handOver((await createInvitationLink(user.id)).invitation_url)
      else if (action === 'resetLink') await handOver((await createResetLink(user.id)).reset_url)
      else if (action === 'invitationEmail') await sent(sendInvitationEmail(user.id))
      else await sent(sendResetEmail(user.id))
    } catch (err) {
      setBanner({ ok: false, ...say(err instanceof Error ? err.message : '', t('adminActionFailed')) })
    } finally {
      setActingId(null)
    }
  }

  return { users, setUsers, replace, load, loading, fetchError, actingId, banner, setBanner, handOver, run }
}
