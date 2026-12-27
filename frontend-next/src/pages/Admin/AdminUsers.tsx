import { useEffect, useMemo, useRef, useState } from 'react'
import { Copy, Loader2, Plus, RefreshCw } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import Notice from '@/components/common/Notice'
import Loading from '@/components/common/Loading'
import { Button } from '@/components/ui/button'
import { useSmtpStatus } from '@/lib/useSmtpStatus'
import { useSay } from '@/lib/serverMessages/useSay'
import { copyText } from '@/lib/copyText'
import { useI18n } from '@/i18n'
import type { CreateUserResponse, RealUser } from './admin.types'
import AdminUserRow from './AdminUserRow'
import AdminUserActions from './AdminUserActions'
import AdminUserCreate from './AdminUserCreate'
import AdminUserEdit from './AdminUserEdit'
import AdminUserDeleteModal from './AdminUserDeleteModal'
import AdminUsersFilter, { type FilterChip } from './AdminUsersFilter'
import { useUserList } from './useUserList'
import type { UserAction } from './userActions'
import './users.css'

const MATCHES: Record<FilterChip, (user: RealUser, now: Date) => boolean> = {
  all: () => true,
  active: (user) => user.is_active,
  disabled: (user) => !user.is_active,
  super_admin: (user) => Boolean(user.is_super_admin),
  unverified: (user) => !user.email_verified,
  expired: (user, now) => Boolean(user.account_expires_at && new Date(user.account_expires_at) < now),
}

export default function AdminUsers() {
  const { t } = useI18n()
  const say = useSay()
  const { smtpAvailable } = useSmtpStatus()
  const list = useUserList()
  const [editing, setEditing] = useState<RealUser | null>(null)
  const [creating, setCreating] = useState(false)
  const [choosing, setChoosing] = useState<RealUser | null>(null)
  const [deleting, setDeleting] = useState<RealUser | null>(null)
  const [search, setSearch] = useState('')
  const [chip, setChip] = useState<FilterChip>('all')
  const notice = useRef<HTMLDivElement>(null)
  // The "Actions" button the focus goes back to once the delete window is gone.
  const trigger = useRef<HTMLElement | null>(null)
  useEffect(() => { if (!deleting && trigger.current?.isConnected) trigger.current.focus() }, [deleting])

  // The result of an action on a row far down the list is brought into view.
  useEffect(() => { if (list.banner) notice.current?.scrollIntoView?.({ block: 'nearest' }) }, [list.banner])

  const shown = useMemo(() => {
    const now = new Date()
    const q = search.toLowerCase()
    return list.users.filter((user) => MATCHES[chip](user, now) &&
      (!q || user.email.toLowerCase().includes(q) || Boolean(user.display_name?.toLowerCase().includes(q))))
  }, [list.users, search, chip])

  function pick(action: UserAction) {
    const user = choosing!
    setChoosing(null)
    if (action === 'delete') {
      list.setBanner(null)
      trigger.current = document.querySelector<HTMLElement>(`[data-actions="${user.id}"]`)
      setDeleting(user)
    }
    else list.run(user, action)
  }

  function created(result: CreateUserResponse) {
    list.setUsers((users) => [result, ...users])
    setCreating(false)
    const link = result.invitation?.invitation_url
    if (link) list.handOver(link, t('adminUserCreated'))
    else list.setBanner({ ok: true, text: `${t('adminUserCreated')} ${result.email}` })
  }

  function saved(updated: RealUser) {
    list.replace(updated)
    setEditing(null)
    list.setBanner({ ok: true, text: `${t('adminUserUpdated')} ${updated.email}` })
  }

  if (creating) return <AdminUserCreate onSave={created} onCancel={() => setCreating(false)} />
  if (editing) return <AdminUserEdit user={editing} onSave={saved} onCancel={() => setEditing(null)} />

  return (
    <SectionCard
      title={t('adminUsersTitle')}
      description={t('adminUsersDesc')}
      actions={
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" className="gap-1.5" onClick={list.load} disabled={list.loading}>
            {list.loading
              ? <Loader2 size={13} className="animate-spin" aria-hidden="true" />
              : <RefreshCw size={13} aria-hidden="true" />}
            {t('refresh')}
          </Button>
          <Button size="sm" variant="outline" className="gap-1.5" onClick={() => { list.setBanner(null); setCreating(true) }}>
            <Plus size={13} aria-hidden="true" /> {t('adminCreateUser')}
          </Button>
        </div>
      }
    >
      <div ref={notice}>
        {list.banner && (
          <Notice
            className="mb-4"
            tone={list.banner.ok ? 'success' : 'error'}
            text={list.banner.text}
            detail={list.banner.detail}
            detailLabel={list.banner.detailLabel}
            onDismiss={() => list.setBanner(null)}
          >
            {list.banner.url && (
              <>
                <span className="w-full select-all font-mono text-xs">{list.banner.url}</span>
                <Button size="sm" variant="outline" className="gap-1.5" onClick={() => copyText(list.banner!.url!)}>
                  <Copy size={13} aria-hidden="true" /> {t('copy')}
                </Button>
              </>
            )}
          </Notice>
        )}
      </div>

      <AdminUsersFilter search={search} filter={chip} onSearch={setSearch} onFilter={setChip} />

      {list.loading && <Loading label={t('adminLoadingUsers')} />}
      {list.fetchError && (
        <Notice tone="error" {...say(list.fetchError, t('adminLoadUsersFailed'))}>
          <Button size="sm" variant="outline" onClick={list.load}>{t('retry')}</Button>
        </Notice>
      )}
      {!list.loading && !list.fetchError && (shown.length === 0 ? (
        <p className="py-6 text-sm text-muted-foreground">
          {list.users.length === 0 ? t('adminNoUsersFound') : t('adminNoUsersMatch')}
        </p>
      ) : (
        <div className="users -mx-4">
          <ul className="divide-y divide-border border-t border-border">
            {shown.map((user) => (
              <AdminUserRow key={user.id} user={user} busy={list.actingId === user.id}
                onEdit={() => { list.setBanner(null); setEditing(user) }} onActions={(button) => { trigger.current = null; button.focus(); setChoosing(user) }} />
            ))}
          </ul>
        </div>
      ))}

      {!smtpAvailable && <p className="mt-3 text-xs text-warning">{t('adminSmtpEmailWarning')}</p>}

      {choosing && (
        <AdminUserActions user={choosing} smtpAvailable={smtpAvailable} onPick={pick} onClose={() => setChoosing(null)} />
      )}
      {deleting && (
        <AdminUserDeleteModal
          user={deleting}
          onClose={() => setDeleting(null)}
          onDeleted={(id) => {
            list.setUsers((users) => users.filter((user) => user.id !== id))
            setDeleting(null)
            list.setBanner({ ok: true, text: t('adminUserDeleted') })
          }}
        />
      )}
    </SectionCard>
  )
}
