import { useState } from 'react'
import ViewSwitch from '@/components/common/ViewSwitch'
import AdminSmtp from './AdminSmtp'
import AdminEmailTemplates from './AdminEmailTemplates'
import { useI18n } from '@/i18n'

export default function AdminEmails() {
  const { t } = useI18n()
  const [view, setView] = useState<'smtp' | 'templates'>('smtp')

  return (
    <div className="flex flex-col gap-4">
      <ViewSwitch value={view} onChange={setView}
        views={[{ id: 'smtp', label: t('adminEmailTabSmtp') }, { id: 'templates', label: t('adminEmailTabTemplates') }]} />
      {view === 'smtp' && <AdminSmtp />}
      {view === 'templates' && <AdminEmailTemplates />}
    </div>
  )
}
