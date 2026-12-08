import { render, screen } from '@testing-library/react'
import { describe, it, expect } from 'vitest'
import { AuthShell } from './AuthShell'
import type { TenantBrandingState } from '../../auth/tenantBranding'
import type { TenantPublicConfig } from '../../theme/branding'

function state(config: TenantPublicConfig | null): TenantBrandingState {
  return { config, loaded: true, tokens: config?.branding ?? {} }
}

const base: TenantPublicConfig = {
  slug: 'acme',
  displayName: 'Acme',
  registrationEnabled: true,
  passwordRecoveryEnabled: true,
}

describe('AuthShell — identity-proofing badge', () => {
  it('shows the Unverified tenant warning when verified is explicitly false', () => {
    render(
      <AuthShell state={state({ ...base, verified: false })} headline="Sign in">
        <div />
      </AuthShell>,
    )
    expect(screen.getByRole('alert')).toHaveTextContent('Unverified tenant')
  })

  it('hides the warning for a verified tenant', () => {
    render(
      <AuthShell state={state({ ...base, verified: true })} headline="Sign in">
        <div />
      </AuthShell>,
    )
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('hides the warning on the unbranded apex (no tenant resolved)', () => {
    render(
      <AuthShell state={state(null)} headline="Sign in">
        <div />
      </AuthShell>,
    )
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('uses the tenant display name as the wordmark when branded without a logo', () => {
    render(
      <AuthShell state={state(base)} headline="Sign in">
        <div />
      </AuthShell>,
    )
    expect(screen.getByText('Acme')).toBeInTheDocument()
  })
})
