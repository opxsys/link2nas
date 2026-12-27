// One e-mail template: reading, saving, restoring and previewing it.
import { useCallback, useEffect, useRef, useState } from 'react'
import {
  getEmailTemplate, previewEmailTemplate, resetEmailTemplate, saveEmailTemplate,
  type EmailTemplate, type EmailTemplatePreview,
} from '@/api/admin-email-templates'
import { useI18n } from '@/i18n'

const words = (err: unknown) => (err instanceof Error ? err.message : '')

export function useEmailTemplate(key: string, lang: string) {
  const { t } = useI18n()
  const [template, setTemplate] = useState<EmailTemplate | null>(null)
  const [subject, setSubject] = useState('')
  const [body, setBody] = useState('')
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [resetting, setResetting] = useState(false)
  const [refusal, setRefusal] = useState<{ raw: string; reset: boolean } | null>(null)
  const [success, setSuccess] = useState<string | null>(null)
  const [preview, setPreview] = useState<EmailTemplatePreview | null>(null)
  const [previewing, setPreviewing] = useState(false)
  const [previewError, setPreviewError] = useState<string | null>(null)
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null)

  function show(next: EmailTemplate) {
    setTemplate(next)
    setSubject(next.subject_template)
    setBody(next.body_template)
  }

  function announce(message: string) {
    setSuccess(message)
    timer.current = setTimeout(() => setSuccess(null), 4000)
  }

  function clearOutcome() {
    if (timer.current) clearTimeout(timer.current)
    setSuccess(null)
    setRefusal(null)
  }

  function clearPreview() {
    setPreview(null)
    setPreviewing(false)
    setPreviewError(null)
  }

  const load = useCallback(async () => {
    setLoading(true)
    setLoadError(null)
    clearOutcome()
    clearPreview()
    try {
      show(await getEmailTemplate(key, lang))
    } catch (err) {
      setLoadError(words(err))
      setTemplate(null)
    } finally {
      setLoading(false)
    }
  }, [key, lang])

  useEffect(() => { load() }, [load])

  async function save() {
    clearOutcome()
    setSaving(true)
    try {
      show(await saveEmailTemplate(key, lang, { subject_template: subject.trim(), body_template: body.trim() }))
      announce(t('adminTplSaved'))
    } catch (err) {
      setRefusal({ raw: words(err), reset: false })
    } finally {
      setSaving(false)
    }
  }

  /** True once the original template is back. */
  async function reset(): Promise<boolean> {
    clearOutcome()
    setResetting(true)
    try {
      show(await resetEmailTemplate(key, lang))
      announce(t('adminTplResetDone'))
      return true
    } catch (err) {
      setRefusal({ raw: words(err), reset: true })
      return false
    } finally {
      setResetting(false)
    }
  }

  async function askPreview() {
    clearPreview()
    setPreviewing(true)
    try {
      setPreview(await previewEmailTemplate(key, lang, { subject_template: subject.trim(), body_template: body.trim() }))
    } catch (err) {
      setPreviewError(words(err))
    } finally {
      setPreviewing(false)
    }
  }

  const edit = (set: (value: string) => void) => (value: string) => { set(value); clearOutcome() }

  return {
    template, subject, body, setSubject: edit(setSubject), setBody: edit(setBody),
    loading, loadError, load, saving, resetting, save, reset, refusal, success, clearOutcome,
    preview, previewing, previewError, askPreview, clearPreview,
  }
}

export type EmailTemplateState = ReturnType<typeof useEmailTemplate>
