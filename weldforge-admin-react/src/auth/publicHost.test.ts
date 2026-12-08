import { describe, it, expect } from 'vitest'
import { slugFromHost } from './publicHost'

const BASE = 'sso.weldforge.org'

describe('slugFromHost', () => {
  it('resolves the leftmost label of a tenant subdomain', () => {
    expect(slugFromHost('acme.sso.weldforge.org', BASE)).toBe('acme')
    expect(slugFromHost('acme.sso.weldforge.org:443', BASE)).toBe('acme')
    expect(slugFromHost('ACME.SSO.WELDFORGE.ORG', BASE)).toBe('acme')
  })

  it('returns null on the apex base domain (the admin portal)', () => {
    expect(slugFromHost('sso.weldforge.org', BASE)).toBeNull()
  })

  it('returns null for reserved root labels', () => {
    for (const r of ['www', 'api', 'admin', 'app', 'mail', 'static']) {
      expect(slugFromHost(`${r}.sso.weldforge.org`, BASE)).toBeNull()
    }
  })

  it('returns null for hosts outside the base domain (suffix-match attack)', () => {
    expect(slugFromHost('acme.sso.weldforge.org.evil.com', BASE)).toBeNull()
    expect(slugFromHost('evil-sso.weldforge.org', BASE)).toBeNull()
    expect(slugFromHost('acme.example.com', BASE)).toBeNull()
  })

  it('returns null for a multi-label sub-subdomain and single-label hosts', () => {
    expect(slugFromHost('a.b.sso.weldforge.org', BASE)).toBeNull()
    expect(slugFromHost('localhost', BASE)).toBeNull()
  })

  it('returns null when no base domain is configured', () => {
    expect(slugFromHost('acme.sso.weldforge.org', '')).toBeNull()
  })
})
