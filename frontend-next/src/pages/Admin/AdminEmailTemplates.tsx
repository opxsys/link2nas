import { useState, useEffect } from 'react'
import SectionCard from '@/components/common/SectionCard'
import Loading from '@/components/common/Loading'
import Notice from '@/components/common/Notice'
import ServerError from '@/components/common/ServerError'
import { Button } from '@/components/ui/button'
import { FIELD } from '@/components/ui/field'
import { useSmtpStatus } from '@/lib/useSmtpStatus'
import { useMe } from '@/lib/useMe'
import { useI18n } from '@/i18n'
import AdminEmailTemplateForm from './AdminEmailTemplateForm'
import AdminEmailTemplatePreview from './AdminEmailTemplatePreview'
import { useEmailTemplate } from './useEmailTemplate'

const SINGLE_USER_HIDDEN_TPLS = new Set(['invitation', 'password_reset', 'email_verification', 'magic_login', 'announcement'])
const LABEL = 'mb-1.5 block text-xs font-medium text-foreground'

export default function AdminEmailTemplates() {
  const { t } = useI18n()
  const { smtpAvailable, smtpLoading } = useSmtpStatus()
  const { me } = useMe()
  const singleUserMode = Boolean(me?.single_user_mode)
  const [selectedKey, setSelectedKey] = useState('invitation')
  const [selectedLang, setSelectedLang] = useState('en')
  const tpl = useEmailTemplate(selectedKey, selectedLang)

  const TEMPLATE_KEYS = [
    { value: 'invitation', label: t('adminTplKeyInvitation') },
    { value: 'password_reset', label: t('adminTplKeyPasswordReset') },
    { value: 'email_verification', label: t('adminTplKeyEmailVerif') },
    { value: 'magic_login', label: t('adminTplKeyMagicLogin') },
    { value: 'smtp_test', label: t('adminTplKeySmtpTest') },
    { value: 'announcement', label: t('adminTplKeyAnnouncement') },
    { value: 'notification_event', label: t('adminTplKeyNotifEvent') },
    { value: 'notification_test', label: t('adminTplKeyNotifTest') },
  ].filter((item) => !(singleUserMode && SINGLE_USER_HIDDEN_TPLS.has(item.value)))

  // The current choice may be one that single-user mode hides.
  useEffect(() => {
    if (singleUserMode && SINGLE_USER_HIDDEN_TPLS.has(selectedKey)) setSelectedKey('smtp_test')
  }, [singleUserMode, selectedKey])

  const showPreview = tpl.previewing || tpl.preview !== null || tpl.previewError !== null

  return (
    <SectionCard title={t('adminTplTitle')} description={t('adminTplDesc')}>
      {!smtpLoading && !smtpAvailable && <Notice className="mb-4" tone="warning" text={t('adminTplSmtpWarning')} />}

      <div className="mb-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="tpl-key" className={LABEL}>{t('adminTplSelectLabel')}</label>
          <select id="tpl-key" className={FIELD} value={selectedKey} disabled={tpl.loading}
            onChange={(e) => setSelectedKey(e.target.value)}>
            {TEMPLATE_KEYS.map(({ value, label }) => <option key={value} value={value}>{label}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor="tpl-lang" className={LABEL}>{t('language')}</label>
          <select id="tpl-lang" className={FIELD} value={selectedLang} disabled={tpl.loading}
            onChange={(e) => setSelectedLang(e.target.value)}>
            <option value="en">{t('langEnglish')}</option>
            <option value="fr">{t('langFrench')}</option>
          </select>
        </div>
      </div>

      {tpl.loading && <Loading label={t('loading')} />}

      {!tpl.loading && tpl.loadError !== null && (
        <ServerError raw={tpl.loadError} fallback={t('adminTplLoadFailed')}>
          <Button size="sm" variant="outline" onClick={tpl.load}>{t('retry')}</Button>
        </ServerError>
      )}

      {!tpl.loading && tpl.loadError === null && tpl.template && (
        <div className={showPreview ? 'flex flex-col gap-4 2xl:flex-row 2xl:items-start' : undefined}>
          <div className={showPreview ? 'min-w-0 2xl:flex-1' : undefined}>
            <AdminEmailTemplateForm key={`${selectedKey} ${selectedLang}`} tpl={tpl} />
          </div>
          {showPreview && (
            <div className="w-full 2xl:sticky 2xl:top-20 2xl:w-[32rem] 2xl:shrink-0">
              <AdminEmailTemplatePreview preview={tpl.preview} loading={tpl.previewing} error={tpl.previewError}
                onDismiss={tpl.clearPreview} />
            </div>
          )}
        </div>
      )}
    </SectionCard>
  )
}
