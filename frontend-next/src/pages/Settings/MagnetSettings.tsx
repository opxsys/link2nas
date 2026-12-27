import { useState } from 'react'
import { AlertTriangle, CheckCircle2, Info } from 'lucide-react'
import SectionCard from '@/components/common/SectionCard'
import { Button } from '@/components/ui/button'
import { useI18n, type TranslationKey } from '@/i18n'
import { useMe } from '@/lib/useMe'
import {
  activateMagnetHandler, deactivateMagnetHandler, handlerSupport, isActivatedFor,
} from '@/lib/magnet'
import { getMagnetAfter, setMagnetAfter } from '@/lib/magnetReturn'

const NOTE = 'flex items-start gap-2 rounded-md bg-muted/50 p-3 text-sm text-muted-foreground'

export default function MagnetSettings() {
  const { t } = useI18n()
  const { me } = useMe()
  const [message, setMessage] = useState<TranslationKey | null>(null)
  const [, setRevision] = useState(0)
  const support = handlerSupport()
  const activated = me ? isActivatedFor(me.id) : false

  function activate() {
    if (!me) return
    try {
      activateMagnetHandler(me.id)
      setMessage('magnetBrowserHint')
    } catch {
      setMessage('magnetActivateFailed')
    }
    setRevision((r) => r + 1)
  }

  function deactivate() {
    setMessage(deactivateMagnetHandler() ? null : 'magnetManualRemove')
    setRevision((r) => r + 1)
  }

  return (
    <SectionCard title={t('magnetSectionTitle')}>
      <div className="flex flex-col gap-4">
        <p className="text-sm text-foreground">{t('magnetIntro')}</p>
        <p className={NOTE}>
          <AlertTriangle size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
          {t('magnetWarning')}
        </p>

        {support !== 'supported' ? (
          <p role="alert" className={NOTE}>
            <Info size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
            {t(support === 'insecure' ? 'magnetInsecure' : 'magnetUnsupported')}
          </p>
        ) : (
          <>
            <p className="flex items-center gap-2 text-sm text-muted-foreground">
              {activated
                ? <CheckCircle2 size={15} aria-hidden="true" />
                : <Info size={15} aria-hidden="true" />}
              {t(activated ? 'magnetActivated' : 'magnetNotActivated')}
            </p>
            <div className="flex flex-wrap gap-2">
              <Button onClick={activate} disabled={!me}>{t('magnetActivate')}</Button>
              <Button variant="outline" onClick={deactivate} disabled={!activated}>
                {t('magnetDeactivate')}
              </Button>
            </div>
          </>
        )}

        {me && support === 'supported' && (
          <fieldset className="flex flex-col gap-2">
            <legend className="mb-2 text-sm font-medium text-foreground">{t('magnetAfterTitle')}</legend>
            {(['stay', 'back'] as const).map((choice) => (
              <label key={choice} className="flex items-center gap-2 text-sm text-foreground pointer-coarse:min-h-11">
                <input
                  type="radio"
                  name="magnet-after"
                  checked={getMagnetAfter(me.id) === choice}
                  onChange={() => { setMagnetAfter(me.id, choice); setRevision((r) => r + 1) }}
                />
                {t(choice === 'stay' ? 'magnetAfterStay' : 'magnetAfterBack')}
              </label>
            ))}
            <p className="text-xs text-muted-foreground">{t('magnetAfterHint')}</p>
          </fieldset>
        )}

        {message && <p role="status" className="text-sm text-foreground">{t(message)}</p>}
        <p className="text-xs text-muted-foreground">{t('magnetLimits')}</p>
      </div>
    </SectionCard>
  )
}
