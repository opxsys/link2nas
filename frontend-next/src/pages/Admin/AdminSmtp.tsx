import { useState, useEffect, useCallback, useRef } from 'react'
import { Loader2, Send } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { getSmtpSettings, saveSmtpSettings, testSmtpSettings } from '@/api/admin-smtp'
import { invalidateSmtpStatus } from '@/lib/useSmtpStatus'
import { invalidateMe } from '@/lib/useMe'
import type { RealSmtpSettings } from './admin.types'
import AdminSmtpFields, { type SmtpFields } from './AdminSmtpFields'
import Loading from '@/components/common/Loading'
import ServerError from '@/components/common/ServerError'
import { useSay } from '@/lib/serverMessages/useSay'
import Notice from '@/components/common/Notice'
import { useI18n } from '@/i18n'

type SaveStatus = 'idle' | 'saving' | 'saved' | 'error'
type TestStatus = 'idle' | 'sending' | 'sent' | 'failed'

function settingsToFields(s: RealSmtpSettings): SmtpFields {
  return {
    enabled: s.enabled,
    host: s.host,
    port: s.port,
    username: s.username,
    password: '',
    fromEmail: s.from_email,
    fromName: s.from_name,
    useTls: s.use_tls,
    useSsl: s.use_ssl,
    hasPassword: s.has_password,
  }
}

export default function AdminSmtp() {
  const { t } = useI18n()
  const say = useSay()
  const [fields, setFields] = useState<SmtpFields>({
    enabled: false, host: '', port: 587, username: '', password: '',
    fromEmail: '', fromName: '', useTls: true, useSsl: false, hasPassword: false,
  })

  const [loading, setLoading] = useState(true)
  const [fetchError, setFetchError] = useState<string | null>(null)
  const [saveStatus, setSaveStatus] = useState<SaveStatus>('idle')
  const [saveMessage, setSaveMessage] = useState('')
  const [testStatus, setTestStatus] = useState<TestStatus>('idle')
  const [testMessage, setTestMessage] = useState('')
  const saveTimer = useRef<ReturnType<typeof setTimeout> | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setFetchError(null)
    try {
      const data = await getSmtpSettings()
      setFields(settingsToFields(data))
    } catch (err) {
      setFetchError(err instanceof Error ? err.message : '')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  function handleChange<K extends keyof SmtpFields>(key: K, value: SmtpFields[K]) {
    setFields((prev) => ({ ...prev, [key]: value }))
    if (saveStatus !== 'idle') { setSaveStatus('idle'); setSaveMessage('') }
    if (testStatus !== 'idle') { setTestStatus('idle'); setTestMessage('') }
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault()
    if (saveTimer.current) clearTimeout(saveTimer.current)
    setSaveStatus('saving')
    setSaveMessage('')
    setTestStatus('idle')
    setTestMessage('')
    try {
      const updated = await saveSmtpSettings({
        enabled: fields.enabled,
        host: fields.host.trim(),
        port: fields.port,
        username: fields.username.trim(),
        password: fields.password,
        from_email: fields.fromEmail.trim(),
        from_name: fields.fromName.trim(),
        use_tls: fields.useTls,
        use_ssl: fields.useSsl,
      })
      setFields(settingsToFields(updated))
      setSaveStatus('saved')
      setSaveMessage(t('adminSmtpSaved'))
      invalidateSmtpStatus()
      invalidateMe()
      saveTimer.current = setTimeout(() => setSaveStatus('idle'), 4000)
    } catch (err) {
      setSaveStatus('error')
      setSaveMessage(err instanceof Error ? err.message : '')
    }
  }

  async function handleTest() {
    setSaveStatus('idle')
    setSaveMessage('')
    setTestStatus('sending')
    setTestMessage('')
    try {
      const result = await testSmtpSettings()
      if (result.ok) {
        setTestStatus('sent')
        setTestMessage(result.message ?? '')
      } else {
        setTestStatus('failed')
        setTestMessage(result.error ?? t('testFailed'))
      }
    } catch (err) {
      setTestStatus('failed')
      setTestMessage(err instanceof Error ? err.message : '')
    }
  }

  if (loading) return <Loading label={t('loading')} />

  if (fetchError !== null) {
    return (
      <ServerError raw={fetchError} fallback={t('adminLoadSmtpFailed')}>
        <Button size="sm" variant="outline" onClick={load}>{t('retry')}</Button>
      </ServerError>
    )
  }

  const busy = saveStatus === 'saving'
  const smtpTestable = fields.enabled && fields.host.trim() !== ''

  return (
    <SectionCard title={t('adminSmtpConfigTitle')} description={t('adminSmtpConfigDesc')}>
      <form onSubmit={handleSave} className="flex flex-col gap-6">
        <AdminSmtpFields fields={fields} disabled={busy} onChange={handleChange} />

        <div className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-3">
            <Button type="submit" size="sm" disabled={busy}>
              {busy && <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />}
              {t('saveChanges')}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={!smtpTestable || busy || testStatus === 'sending'}
              onClick={handleTest}
            >
              {testStatus === 'sending'
                ? <Loader2 size={13} className="mr-1.5 animate-spin" aria-hidden="true" />
                : <Send size={13} className="mr-1.5" aria-hidden="true" />}
              {t('adminSendTestEmail')}
            </Button>
          </div>
          {!smtpTestable && (
            <p className="text-xs text-warning">
              {t('adminSmtpNotTestable')}
            </p>
          )}
        </div>

        {saveStatus === 'saved' && (
          <Notice tone="success" text={saveMessage}
            onDismiss={() => { if (saveTimer.current) clearTimeout(saveTimer.current); setSaveStatus('idle') }} />
        )}
        {saveStatus === 'error' && (
          <ServerError raw={saveMessage} fallback={t('saveFailed')} onDismiss={() => setSaveStatus('idle')} />
        )}
        {testStatus === 'sent' && (
          <Notice tone="success" {...say(testMessage, t('smtpTestEmailSent'))} onDismiss={() => setTestStatus('idle')} />
        )}
        {testStatus === 'failed' && (
          <ServerError raw={testMessage} fallback={t('testFailed')} onDismiss={() => setTestStatus('idle')} />
        )}
      </form>
    </SectionCard>
  )
}
