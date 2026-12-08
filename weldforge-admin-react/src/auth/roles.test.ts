import { describe, it, expect } from 'vitest'
import { homeTenantSlug, isSuperAdmin } from './roles'

describe('isSuperAdmin', () => {
  it('is true for the sa claim', () => {
    expect(isSuperAdmin({ sa: true })).toBe(true)
  })
  it('is true for adm === SUPER_ADMIN', () => {
    expect(isSuperAdmin({ adm: 'SUPER_ADMIN' })).toBe(true)
  })
  it('is false otherwise', () => {
    expect(isSuperAdmin({ adm: 'ADMIN' })).toBe(false)
    expect(isSuperAdmin({ sa: false })).toBe(false)
    expect(isSuperAdmin({})).toBe(false)
    expect(isSuperAdmin(null)).toBe(false)
  })
})

describe('homeTenantSlug', () => {
  it('reads the tenant claim', () => {
    expect(homeTenantSlug({ tenant: 'acme' })).toBe('acme')
  })
  it('is null when absent', () => {
    expect(homeTenantSlug({})).toBeNull()
    expect(homeTenantSlug(null)).toBeNull()
  })
})
