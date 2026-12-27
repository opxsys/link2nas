import { afterEach, describe, expect, it, vi } from 'vitest'
import { copyText } from '@/lib/copyText'

/** What `execCommand('copy')` would take: the selected field, and where it sits. */
function selectionCopy(result = true) {
  const seen: { text?: string; host?: string } = {}
  document.execCommand = vi.fn(() => {
    const field = document.querySelector('textarea')!
    seen.text = field.value
    seen.host = field.parentElement!.tagName
    return result
  })
  return seen
}

afterEach(() => {
  vi.unstubAllGlobals()
  document.body.innerHTML = ''
})

describe('copyText', () => {
  it('uses the clipboard when the address has one', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    vi.stubGlobal('navigator', { clipboard: { writeText } })
    expect(await copyText('lien')).toBe(true)
    expect(writeText).toHaveBeenCalledWith('lien')
  })

  it('still copies over plain HTTP, and leaves nothing behind', async () => {
    vi.stubGlobal('navigator', {})
    const seen = selectionCopy()
    expect(await copyText('un\ndeux')).toBe(true)
    expect(seen).toEqual({ text: 'un\ndeux', host: 'BODY' })
    expect(document.querySelector('textarea')).toBeNull()
  })

  it('copies from inside an open window, and gives the focus back', async () => {
    vi.stubGlobal('navigator', {})
    document.body.innerHTML = '<dialog open><button>Copier</button></dialog>'
    const button = document.querySelector('button')!
    button.focus()
    const seen = selectionCopy()
    await copyText('lien')
    expect(seen.host).toBe('DIALOG')
    expect(document.activeElement).toBe(button)
  })

  it('says so when nothing could be copied', async () => {
    vi.stubGlobal('navigator', {})
    selectionCopy(false)
    expect(await copyText('lien')).toBe(false)
  })

  it('is the only way the interface reaches the clipboard', () => {
    const sources = import.meta.glob('../{pages,components,lib}/**/*.{ts,tsx}', { query: '?raw', import: 'default', eager: true })
    const direct = Object.entries(sources)
      .filter(([, source]) => String(source).includes('navigator.clipboard'))
      .map(([file]) => file)
    expect(direct).toEqual(['../lib/copyText.ts'])
  })
})
