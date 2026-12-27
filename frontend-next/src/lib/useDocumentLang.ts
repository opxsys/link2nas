import { useEffect } from 'react'

/** Tells the browser and assistive technology which language is on screen. */
export function useDocumentLang(lang: string) {
  useEffect(() => { document.documentElement.lang = lang }, [lang])
}
