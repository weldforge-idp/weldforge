import { useMemo, type ReactNode } from 'react'
import { useSearchParams } from 'react-router-dom'
import { ThemeProvider } from '@mui/material/styles'
import { useTenantBranding, type TenantBrandingState } from '../../auth/tenantBranding'
import { DEFAULT_BRANDING, type TenantBranding } from '../../theme/branding'
import { buildTheme } from '../../theme/theme'
import './authShell.css'

/**
 * Resolve the branding for the current auth page from the host + OIDC
 * continuation. A thin hook so every page loads branding the same way and
 * the AuthShell stays a pure presentational component.
 */
export function useAuthBranding(): TenantBrandingState {
  const [params] = useSearchParams()
  return useTenantBranding(params.get('oidcReturnTo'))
}

function tokenString(tokens: TenantBranding, key: keyof TenantBranding): string | null {
  const v = tokens[key]
  return typeof v === 'string' && v.length > 0 ? v : null
}

export interface AuthShellProps {
  state: TenantBrandingState
  headline: string
  subline?: string | null
  children: ReactNode
}

/**
 * Branding-aware visual shell shared by every public auth screen. Applies the
 * tenant wordmark/logo/eyebrow, the identity-proofing banner, and the footer;
 * the caller slots the form into `children`. Mirrors the Angular
 * `AuthShellComponent`. See docs/auth-url-spec.md.
 */
export function AuthShell({ state, headline, subline, children }: AuthShellProps) {
  const { config, tokens } = state
  const displayName = config?.displayName ?? 'WeldForge'

  // A branded tenant with no logo image gets a text wordmark, not the
  // WeldForge shield; only the unbranded default falls back to the shield.
  const logoUrl = tokenString(tokens, 'logoUrl') ?? (config ? null : 'weldforge-logo.svg')
  const wordmark = tokenString(tokens, 'wordmark') ?? displayName
  const eyebrow = tokenString(tokens, 'eyebrow') ?? (config ? null : '// secure access')
  const hideFooter = !!tokens.hideFooter || !!config

  // Show the "Unverified tenant" warning only once branding has loaded AND the
  // verified flag is explicitly false — never on the unbranded apex or while
  // loading, which would train users to dismiss the warning.
  const showUnverified = !!config && config.verified === false
  const host = typeof window !== 'undefined' && window.location ? window.location.host : ''

  // The shell is dark by default (WeldForge house theme); a tenant that sets
  // `theme: "light"` gets a light MUI theme so its form fields are legible.
  // Themed here, scoped to the card, so the inputs match the CSS-var palette.
  const mode: 'light' | 'dark' = tokens.theme === 'light' ? 'light' : 'dark'
  const theme = useMemo(
    () => buildTheme({ ...DEFAULT_BRANDING, ...tokens }, mode),
    [tokens, mode],
  )

  return (
    <ThemeProvider theme={theme}>
      <div className="wf-login-shell">
        <div className="wf-login-card">
        {showUnverified && (
          <div className="wf-unverified-banner" role="alert">
            <strong>Unverified tenant.</strong> Confirm the URL <code>{host}</code> matches the
            site you expected before entering credentials.
          </div>
        )}
        <div className="wf-login-header">
          {logoUrl ? (
            <img src={logoUrl} alt={displayName} height={44} />
          ) : (
            <div className="wf-wordmark">{wordmark}</div>
          )}
          {eyebrow && <div className="wf-eyebrow">{eyebrow}</div>}
          <h1>{headline}</h1>
          {subline && <p className="wf-sub">{subline}</p>}
        </div>

        {children}

        {!hideFooter && (
          <div className="wf-footer">
            <span>OAUTH2 · OIDC · SAML · X.509 · SCIM · TOTP · FIDO2</span>
          </div>
        )}
        </div>
      </div>
    </ThemeProvider>
  )
}
