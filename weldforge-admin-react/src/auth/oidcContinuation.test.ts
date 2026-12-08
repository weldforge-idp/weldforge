import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import {
  safeOidcReturnUrl,
  resolvePostAuthTarget,
  oidcClientIdFrom,
  stashOidcContinuation,
  takeOidcContinuation,
} from './oidcContinuation'

const BASE = 'weldforge.org'

/** base64url-encode a string, matching how the backend encodes oidcReturnTo. */
function b64url(s: string): string {
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

describe('safeOidcReturnUrl', () => {
  it('accepts an https URL on a subdomain of the base domain', () => {
    const raw = b64url('https://acme.sso.weldforge.org/t/acme/oauth2/authorize?client_id=x')
    expect(safeOidcReturnUrl(raw, BASE)).toBe(
      'https://acme.sso.weldforge.org/t/acme/oauth2/authorize?client_id=x',
    )
  })

  it('accepts the apex base domain itself', () => {
    const raw = b64url('https://weldforge.org/authorize')
    expect(safeOidcReturnUrl(raw, BASE)).toBe('https://weldforge.org/authorize')
  })

  it('rejects http (non-TLS)', () => {
    expect(safeOidcReturnUrl(b64url('http://sso.weldforge.org/x'), BASE)).toBeNull()
  })

  it('rejects a foreign host', () => {
    expect(safeOidcReturnUrl(b64url('https://evil.example/x'), BASE)).toBeNull()
  })

  it('rejects the suffix-match attack host', () => {
    expect(safeOidcReturnUrl(b64url('https://sso.weldforge.org.evil.com/x'), BASE)).toBeNull()
    expect(safeOidcReturnUrl(b64url('https://evil-weldforge.org/x'), BASE)).toBeNull()
  })

  it('rejects malformed base64 and non-absolute URLs', () => {
    expect(safeOidcReturnUrl('!!!not base64!!!', BASE)).toBeNull()
    expect(safeOidcReturnUrl(b64url('/relative/path'), BASE)).toBeNull()
  })

  it('returns null for an empty continuation or empty base', () => {
    expect(safeOidcReturnUrl(null, BASE)).toBeNull()
    expect(safeOidcReturnUrl(b64url('https://sso.weldforge.org/x'), '')).toBeNull()
  })
})

describe('resolvePostAuthTarget', () => {
  it('prefers a valid external continuation', () => {
    const raw = b64url('https://sso.weldforge.org/authorize?client_id=x')
    const params = new URLSearchParams({ oidcReturnTo: raw, returnUrl: '/users' })
    expect(resolvePostAuthTarget(params, '/tenants', BASE)).toEqual({
      kind: 'external',
      url: 'https://sso.weldforge.org/authorize?client_id=x',
    })
  })

  it('falls back to a safe in-app returnUrl', () => {
    const params = new URLSearchParams({ returnUrl: '/users' })
    expect(resolvePostAuthTarget(params, '/tenants', BASE)).toEqual({
      kind: 'internal',
      route: '/users',
    })
  })

  it('refuses a protocol-relative returnUrl and uses the fallback route', () => {
    const params = new URLSearchParams({ returnUrl: '//evil.example' })
    expect(resolvePostAuthTarget(params, '/tenants', BASE)).toEqual({
      kind: 'internal',
      route: '/tenants',
    })
  })

  it('uses the fallback when nothing is supplied', () => {
    expect(resolvePostAuthTarget(new URLSearchParams(), '/tenants', BASE)).toEqual({
      kind: 'internal',
      route: '/tenants',
    })
  })
})

describe('oidcClientIdFrom', () => {
  it('extracts client_id from a safe continuation', () => {
    const raw = b64url('https://sso.weldforge.org/authorize?client_id=portal&scope=openid')
    expect(oidcClientIdFrom(raw, BASE)).toBe('portal')
  })
  it('yields null for a foreign continuation even if it has a client_id', () => {
    const raw = b64url('https://evil.example/authorize?client_id=portal')
    expect(oidcClientIdFrom(raw, BASE)).toBeNull()
  })
})

describe('stash / take continuation', () => {
  beforeEach(() => {
    sessionStorage.clear()
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-12-08T10:00:00Z'))
  })
  afterEach(() => {
    vi.useRealTimers()
    sessionStorage.clear()
  })

  it('round-trips a safe continuation and is single-use', () => {
    const raw = b64url('https://sso.weldforge.org/authorize?client_id=x')
    stashOidcContinuation(raw)
    expect(takeOidcContinuation(BASE)).toBe('https://sso.weldforge.org/authorize?client_id=x')
    // single-use: a second take yields nothing
    expect(takeOidcContinuation(BASE)).toBeNull()
  })

  it('expires after the TTL', () => {
    stashOidcContinuation(b64url('https://sso.weldforge.org/authorize'))
    vi.advanceTimersByTime(11 * 60 * 1000) // > 10 min TTL
    expect(takeOidcContinuation(BASE)).toBeNull()
  })

  it('stashing null clears any stale value', () => {
    stashOidcContinuation(b64url('https://sso.weldforge.org/authorize'))
    stashOidcContinuation(null)
    expect(takeOidcContinuation(BASE)).toBeNull()
  })
})
