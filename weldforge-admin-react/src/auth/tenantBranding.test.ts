import { describe, it, expect, afterEach } from 'vitest'
import { applyBrandingToDocument, toggleEnabled } from './tenantBranding'
import type { TenantPublicConfig } from '../theme/branding'

function config(overrides: Partial<TenantPublicConfig> = {}): TenantPublicConfig {
  return {
    slug: 'acme',
    displayName: 'Acme',
    registrationEnabled: true,
    passwordRecoveryEnabled: true,
    ...overrides,
  }
}

afterEach(() => {
  applyBrandingToDocument(null)
})

describe('applyBrandingToDocument', () => {
  it('maps branding tokens onto --wf-* CSS variables', () => {
    applyBrandingToDocument(
      config({ branding: { primaryColor: '#123456', bg2Color: '#000000' } }),
    )
    const root = document.documentElement
    expect(root.style.getPropertyValue('--wf-blue')).toBe('#123456')
    expect(root.style.getPropertyValue('--wf-bg-2')).toBe('#000000')
  })

  it('toggles the wf-light body class for a light tenant only', () => {
    applyBrandingToDocument(config({ branding: { theme: 'light' } }))
    expect(document.body.classList.contains('wf-light')).toBe(true)
    applyBrandingToDocument(config({ branding: { theme: 'dark' } }))
    expect(document.body.classList.contains('wf-light')).toBe(false)
  })

  it('clears a previous tenant\'s overrides when branding changes', () => {
    applyBrandingToDocument(config({ branding: { primaryColor: '#123456' } }))
    applyBrandingToDocument(config({ branding: {} }))
    expect(document.documentElement.style.getPropertyValue('--wf-blue')).toBe('')
  })
})

describe('toggleEnabled', () => {
  it('defaults to ON when there is no config (apex / pre-load)', () => {
    expect(toggleEnabled(null, 'registrationEnabled')).toBe(true)
    expect(toggleEnabled(null, 'passwordRecoveryEnabled')).toBe(true)
  })

  it('honours an explicit false from the tenant', () => {
    expect(toggleEnabled(config({ registrationEnabled: false }), 'registrationEnabled')).toBe(false)
    expect(toggleEnabled(config({ passwordRecoveryEnabled: false }), 'passwordRecoveryEnabled')).toBe(
      false,
    )
  })
})
