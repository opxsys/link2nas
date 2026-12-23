import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  activateMagnetHandler, canAutoSubmit, captureMagnetFromLocation, deactivateMagnetHandler,
  getPendingMagnet, handlerSupport, isValidMagnet, parseMagnetFragment, rememberUser,
  PENDING_TTL_MS,
} from '@/lib/magnet'
import { fragment, HASH, MAGNET } from './magnet.helpers'

const register = vi.fn()

beforeEach(() => {
  localStorage.clear()
  sessionStorage.clear()
  register.mockReset()
  Object.defineProperty(window, 'isSecureContext', { value: true, configurable: true })
  Object.defineProperty(navigator, 'registerProtocolHandler', { value: register, configurable: true })
})
afterEach(() => { window.history.replaceState(null, '', '/') })

function registeredKey(): string {
  return /#k=([0-9a-f]+)&u=%s$/.exec(register.mock.calls[0][1])![1]
}

function open(url: string) {
  window.history.replaceState(null, '', url)
  captureMagnetFromLocation()
}

describe('isValidMagnet', () => {
  it.each([
    MAGNET,
    `magnet:?dn=x&xt=urn:btih:${'B'.repeat(32)}`,
    `magnet:?xt=urn%3Abtih%3A${HASH}`,
    `magnet:?xt=urn:btmh:1220${'c'.repeat(64)}`,
  ])('accepts %s', (value) => expect(isValidMagnet(value)).toBe(true))

  it.each([
    '',
    'https://example.com/file',
    'magnet:?dn=only-a-name',
    'magnet:?xt=urn:btih:tooshort',
    `${MAGNET}\nhttps://evil.example/payload`,
    `${MAGNET}\r\n${MAGNET}`,
    `${MAGNET} `,
    `magnet:?xt=urn:btih:${HASH}&dn=${'x'.repeat(9000)}`,
  ])('rejects %j', (value) => expect(isValidMagnet(value)).toBe(false))
})

describe('fragment capture', () => {
  it('decodes exactly once', () => {
    expect(parseMagnetFragment(`#k=abc&u=${encodeURIComponent(MAGNET)}`))
      .toEqual({ key: 'abc', magnet: MAGNET })
  })

  it('refuses malformed encoding and injected lines', () => {
    expect(parseMagnetFragment('#k=abc&u=%E0%A4%A').magnet).toBeNull()
    expect(parseMagnetFragment(`#k=abc&u=${encodeURIComponent(`${MAGNET}\nhttp://x`)}`).magnet).toBeNull()
  })

  it('moves the link out of the URL', () => {
    open(fragment('nope'))
    expect(window.location.href).toBe('https://link2nas.test/magnet')
    expect(getPendingMagnet()).toMatchObject({ magnet: MAGNET, trusted: false, submitted: false })
  })

  it('expires the pending link', () => {
    open(fragment('nope'))
    expect(getPendingMagnet(Date.now() + PENDING_TTL_MS + 1)).toBeNull()
    expect(sessionStorage.length).toBe(0)
  })
})

describe('automatic submission', () => {
  it('accepts the activated user with the registered key', () => {
    activateMagnetHandler('alice')
    open(fragment(registeredKey()))
    expect(canAutoSubmit(getPendingMagnet()!, 'alice')).toBe(true)
  })

  it('refuses a forged link', () => {
    activateMagnetHandler('alice')
    open(fragment('forged'))
    expect(canAutoSubmit(getPendingMagnet()!, 'alice')).toBe(false)
  })

  it('refuses another user, even one who also activated', () => {
    activateMagnetHandler('bob')
    activateMagnetHandler('alice')
    open(fragment(registeredKey()))
    expect(canAutoSubmit(getPendingMagnet()!, 'bob')).toBe(false)
  })

  it('refuses when no identity was known at capture time', () => {
    activateMagnetHandler('alice')
    localStorage.removeItem('link2nas_magnet_last_user')
    open(fragment(registeredKey()))
    rememberUser('alice')
    expect(canAutoSubmit(getPendingMagnet()!, 'alice')).toBe(false)
  })

  it('refuses after dissociation and reuses the same handler URL', () => {
    activateMagnetHandler('alice')
    const key = registeredKey()
    expect(deactivateMagnetHandler()).toBe(false) // jsdom has no unregisterProtocolHandler
    open(fragment(key))
    expect(canAutoSubmit(getPendingMagnet()!, 'alice')).toBe(false)
    activateMagnetHandler('alice')
    expect(register.mock.calls[1][1]).toBe(register.mock.calls[0][1])
  })

  it('reports insecure and unsupported browsers', () => {
    Object.defineProperty(window, 'isSecureContext', { value: false, configurable: true })
    expect(handlerSupport()).toBe('insecure')
    Object.defineProperty(window, 'isSecureContext', { value: true, configurable: true })
    Object.defineProperty(navigator, 'registerProtocolHandler', { value: undefined, configurable: true })
    expect(handlerSupport()).toBe('unsupported')
  })
})
