import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import type { TenantPublicConfig } from '../../theme/branding'

// Control the branding the page sees, so the feature-toggle behaviour can be
// asserted without a network. useAuthBranding (in AuthShell) wraps this hook.
const brandingState = { config: null as TenantPublicConfig | null, loaded: true, tokens: {} }
vi.mock('../../auth/tenantBranding', () => ({
  useTenantBranding: () => brandingState,
}))

// Keep the page off the network and out of the WebAuthn/auth machinery.
vi.mock('../../auth/webauthn', () => ({
  webauthnAvailable: () => false,
  assertPasskey: vi.fn(),
}))
vi.mock('../../auth/AuthProvider', () => ({
  useAuth: () => ({
    login: vi.fn(),
    verifyMfa: vi.fn(),
    register: vi.fn(),
    logout: vi.fn(),
    adopt: vi.fn(),
  }),
}))

import { LoginPage } from './LoginPage'

function renderLogin() {
  return render(
    <MemoryRouter initialEntries={['/login']}>
      <LoginPage />
    </MemoryRouter>,
  )
}

beforeEach(() => {
  // Social-providers fetch -> empty list (non-ok is swallowed to []).
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => ({ ok: false, status: 404, json: async () => [], text: async () => '' })),
  )
})
afterEach(() => {
  vi.unstubAllGlobals()
})

describe('LoginPage — feature toggles', () => {
  it('shows both links on an unbranded page (defaults on)', async () => {
    brandingState.config = null
    renderLogin()
    expect(await screen.findByText('Forgot your password?')).toBeInTheDocument()
    expect(screen.getByText('Create an account')).toBeInTheDocument()
  })

  it('hides "Create an account" when registration is disabled', async () => {
    brandingState.config = {
      slug: 'acme',
      displayName: 'Acme',
      registrationEnabled: false,
      passwordRecoveryEnabled: true,
    }
    renderLogin()
    expect(await screen.findByText('Forgot your password?')).toBeInTheDocument()
    expect(screen.queryByText('Create an account')).toBeNull()
  })

  it('hides "Forgot your password?" when recovery is disabled', async () => {
    brandingState.config = {
      slug: 'acme',
      displayName: 'Acme',
      registrationEnabled: true,
      passwordRecoveryEnabled: false,
    }
    renderLogin()
    expect(await screen.findByText('Create an account')).toBeInTheDocument()
    expect(screen.queryByText('Forgot your password?')).toBeNull()
  })

  it('renders the branded headline for the tenant', async () => {
    brandingState.config = {
      slug: 'acme',
      displayName: 'Acme',
      registrationEnabled: true,
      passwordRecoveryEnabled: true,
    }
    renderLogin()
    await waitFor(() =>
      expect(screen.getByRole('heading', { name: 'Sign in to Acme' })).toBeInTheDocument(),
    )
  })
})
