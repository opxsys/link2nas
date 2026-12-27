import { useState, useEffect, useCallback, useRef } from 'react'
import { RefreshCw, Loader2, CheckCircle2, AlertCircle, RotateCcw } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { getAntiAbuse, resetAntiAbuseAll, resetAntiAbuseKind } from '@/api/admin-security'
import type { AntiAbuseStatus, AntiAbuseCounter } from './admin.types'
import { useMe } from '@/lib/useMe'
import Loading from '@/components/common/Loading'
import Notice from '@/components/common/Notice'
import ServerError from '@/components/common/ServerError'
import { useI18n } from '@/i18n'

const SINGLE_USER_HIDDEN_KINDS = new Set([
  'login',
  'magic_login_request',
  'magic_login_confirm',
  'password_reset_confirm',
  'email_verification_confirm',
  'email_verification_request',
  'admin_invitation_email',
  'admin_password_reset_email',
  'token_status',
  'invitation_accept',
  'me_password_change',
  'oidc_initiate',
  'oidc_callback',
  'oidc_complete',
  'identity_proxy_login',
])

type ActionStatus = 'idle' | 'ok' | 'error'

function fmt(v: number | null | undefined): string {
  return v == null ? '—' : String(v)
}

function StatusBadge({ status }: { status: AntiAbuseCounter['status'] }) {
  const { t } = useI18n()
  return status === 'ok' ? (
    <span className="inline-flex items-center gap-1 text-xs text-success">
      <CheckCircle2 size={12} aria-hidden="true" /> OK
    </span>
  ) : (
    <span className="inline-flex items-center gap-1 text-xs text-warning">
      <AlertCircle size={12} aria-hidden="true" /> {t('adminAAUnavailable')}
    </span>
  )
}

export default function AdminSecurityAntiAbuse() {
  const { t } = useI18n()
  const { me } = useMe()
  const singleUserMode = Boolean(me?.single_user_mode)
  const [data, setData] = useState<AntiAbuseStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [fetchError, setFetchError] = useState<string | null>(null)

  const visibleCounters = data?.counters.filter(
    (counter) => !singleUserMode || !SINGLE_USER_HIDDEN_KINDS.has(counter.kind),
  ) ?? []

  const [resettingKind, setResettingKind] = useState<string | null>(null)
  const [resettingAll, setResettingAll] = useState(false)
  const [actionStatus, setActionStatus] = useState<ActionStatus>('idle')
  const [actionMessage, setActionMessage] = useState('')
  const actionTimer = useRef<ReturnType<typeof setTimeout> | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setFetchError(null)
    try {
      setData(await getAntiAbuse())
    } catch (err) {
      setFetchError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  async function handleResetKind(kind: string) {
    if (actionTimer.current) clearTimeout(actionTimer.current)
    setResettingKind(kind)
    setActionStatus('idle')
    try {
      await resetAntiAbuseKind(kind)
      setActionStatus('ok')
      setActionMessage(`${t('adminAAKindReset')} ${data?.counters.find((c) => c.kind === kind)?.label ?? kind}`)
      actionTimer.current = setTimeout(() => setActionStatus('idle'), 4000)
      await load()
    } catch (err) {
      setActionStatus('error')
      setActionMessage(err instanceof Error ? err.message : '')
    } finally {
      setResettingKind(null)
    }
  }

  async function handleResetAll() {
    if (actionTimer.current) clearTimeout(actionTimer.current)
    setResettingAll(true)
    setActionStatus('idle')
    try {
      await resetAntiAbuseAll()
      setActionStatus('ok')
      setActionMessage(t('adminAAAllReset'))
      actionTimer.current = setTimeout(() => setActionStatus('idle'), 4000)
      await load()
    } catch (err) {
      setActionStatus('error')
      setActionMessage(err instanceof Error ? err.message : '')
    } finally {
      setResettingAll(false)
    }
  }

  const busy = resettingAll || resettingKind !== null

  return (
    <SectionCard title={t('adminAntiAbuseTitle')} description={t('adminAntiAbuseDesc')}>
      <div className="flex flex-col gap-4">
        {loading && <Loading label={t('loading')} />}

        {fetchError !== null && (
          <ServerError raw={fetchError} fallback={t('adminLoadAntiAbuse')}>
            <Button size="sm" variant="outline" onClick={load}>{t('retry')}</Button>
          </ServerError>
        )}

        {data && (
          <>
            <div className="flex flex-wrap items-center gap-3">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-muted px-2.5 py-0.5 text-xs font-medium text-foreground">
                {t('adminAABackend')} : {data.backend === 'disabled' ? t('adminAABackendOff') : data.backend === 'memory' ? t('adminAABackendMemory') : data.backend}
              </span>
              {data.redis_enabled && (
                <span className="text-xs text-success">Redis</span>
              )}
              <Button size="sm" variant="outline" disabled={busy || loading} onClick={load}>
                {loading
                  ? <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />
                  : <RefreshCw size={13} className="mr-1.5" aria-hidden="true" />}
                {t('refresh')}
              </Button>
            </div>

            {data.note && (
              <p className="text-xs text-warning">{data.note}</p>
            )}

            <ul className="divide-y divide-border" aria-label={t('adminAntiAbuseTitle')}>
              {visibleCounters.map((c) => (
                <li key={c.kind} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2.5">
                  <div className="min-w-48 flex-1 [overflow-wrap:anywhere]">
                    <p className="flex flex-wrap items-center gap-2 text-sm font-medium text-foreground">
                      {c.label}
                      <StatusBadge status={c.status} />
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {t('adminAALimit')} : {c.limit} · {t('adminAAWindow')} : {c.window_seconds} s
                      {' · '}{t('adminAAActiveIds')} : {fmt(c.active_identities)} · {t('adminAAEstHits')} : {fmt(c.estimated_hits)}
                    </p>
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    aria-label={`${t('adminAAReset')} : ${c.label}`}
                    disabled={busy}
                    onClick={() => handleResetKind(c.kind)}
                  >
                    {resettingKind === c.kind
                      ? <Loader2 size={11} className="animate-spin" aria-hidden="true" />
                      : t('adminAAReset')}
                  </Button>
                </li>
              ))}
            </ul>

            <div className="flex flex-col gap-2">
              <div>
                <Button size="sm" variant="outline" disabled={busy} onClick={handleResetAll}>
                  {resettingAll
                    ? <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />
                    : <RotateCcw size={13} className="mr-1.5" aria-hidden="true" />}
                  {t('adminAAResetAll')}
                </Button>
              </div>
              {actionStatus === 'ok' && (
                <Notice tone="success" text={actionMessage}
                  onDismiss={() => { if (actionTimer.current) clearTimeout(actionTimer.current); setActionStatus('idle') }} />
              )}
              {actionStatus === 'error' && (
                <ServerError raw={actionMessage} fallback={t('resetFailed')} onDismiss={() => setActionStatus('idle')} />
              )}
            </div>
          </>
        )}
      </div>
    </SectionCard>
  )
}
