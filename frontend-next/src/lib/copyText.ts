/** True when the text reached the clipboard. */
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    // A plain HTTP address has no clipboard: copy a selection instead. This
    // runs within the click when the clipboard is absent, as browsers require.
    return copySelection(text)
  }
}

function copySelection(text: string): boolean {
  // Inside the open window if there is one: nothing behind it can be selected.
  const windows = document.querySelectorAll('dialog[open]')
  const host = windows[windows.length - 1] ?? document.body
  const focused = document.activeElement as HTMLElement | null
  const field = document.createElement('textarea')
  field.value = text
  field.readOnly = true
  field.setAttribute('aria-hidden', 'true')
  field.style.cssText = 'position:fixed;top:0;left:0;opacity:0'
  host.append(field)
  field.select()
  try {
    return document.execCommand('copy')
  } catch {
    return false
  } finally {
    field.remove()
    focused?.focus({ preventScroll: true })
  }
}
