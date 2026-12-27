// The window shared by the thirteen dialogs. jsdom has no showModal: the focus
// trap itself is checked in real browsers (docs/ux-audit/tools/keyboard.mjs).
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { useState } from 'react'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import Modal from '@/components/common/Modal'

beforeAll(() => {
  HTMLDialogElement.prototype.showModal = function () { this.setAttribute('open', '') }
  HTMLDialogElement.prototype.close = function () { this.removeAttribute('open') }
})
afterEach(cleanup)

function Harness({ busy = false, dismissOnBackdrop = true, onClose = () => {} }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>Open</button>
      {open && (
        <Modal title="A window" busy={busy} dismissOnBackdrop={dismissOnBackdrop} onClose={() => { onClose(); setOpen(false) }}>
          <input aria-label="Name" data-autofocus />
        </Modal>
      )}
    </>
  )
}

function open(props: Parameters<typeof Harness>[0] = {}) {
  render(<Harness {...props} />)
  const opener = screen.getByRole('button', { name: 'Open' })
  act(() => opener.focus())
  fireEvent.click(opener)
  return { opener, dialog: screen.getByRole('dialog', { name: 'A window' }) }
}

/** What the browser sends to a modal dialog when Escape is pressed. */
const escape = (dialog: HTMLElement) => fireEvent(dialog, new Event('cancel', { cancelable: true }))

describe('Modal', () => {
  it('focuses the marked field and gives the focus back to the opener', () => {
    const { opener, dialog } = open()
    expect(document.activeElement).toBe(screen.getByRole('textbox', { name: 'Name' }))
    escape(dialog)
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(document.activeElement).toBe(opener)
  })

  it('closes from a click beside it, not from a click inside', () => {
    const { dialog } = open()
    fireEvent.mouseDown(screen.getByRole('textbox'))
    expect(screen.queryByRole('dialog')).not.toBeNull()
    fireEvent.mouseDown(dialog)
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('keeps a form open on an outside click when asked to', () => {
    const { dialog } = open({ dismissOnBackdrop: false })
    fireEvent.mouseDown(dialog)
    expect(screen.queryByRole('dialog')).not.toBeNull()
  })

  it('does not close while a request runs', () => {
    const onClose = vi.fn()
    const { dialog } = open({ busy: true, onClose })
    escape(dialog)
    fireEvent.mouseDown(dialog)
    fireEvent.click(screen.getByRole('button', { name: /close|fermer/i }))
    expect(onClose).not.toHaveBeenCalled()
  })
})
