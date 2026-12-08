// Per-tenant branding tokens, mirrored from the backend `tenants.branding`
// JSON so the React portal themes exactly as the Angular one did. Every field
// is optional; unset falls back to the WeldForge defaults.
export interface TenantBranding {
  displayName?: string
  logoUrl?: string
  wordmark?: string
  eyebrow?: string
  headline?: string
  ctaLabel?: string
  hideFooter?: boolean
  /** `"light"` scopes the light colour theme; anything else is the dark default. */
  theme?: string
  primaryColor?: string
  primaryDarkColor?: string
  accentColor?: string
  accentDarkColor?: string
  bgColor?: string
  bg2Color?: string
  bg3Color?: string
  borderColor?: string
  textColor?: string
  text2Color?: string
  text3Color?: string
  displayFont?: string
  sansFont?: string
  monoFont?: string
  tagline?: string
}

/**
 * The public, pre-login branding document the backend serves at
 * `GET /api/auth/tenants/{slug}/branding`. `branding` is the free-form token
 * map above; the top-level flags drive feature toggles and the identity-proofing
 * badge. Mirrors the Angular `TenantBranding` service response.
 */
export interface TenantPublicConfig {
  slug: string
  displayName: string
  registrationEnabled: boolean
  passwordRecoveryEnabled: boolean
  /**
   * Identity-proofed by a platform super-admin. When explicitly false, the
   * auth shell renders an "Unverified tenant" warning so users can spot a
   * look-alike tenant before typing credentials. See docs/auth-url-spec.md.
   */
  verified?: boolean
  branding?: TenantBranding | null
}

export const DEFAULT_BRANDING: TenantBranding = {
  displayName: 'WeldForge',
  primaryColor: '#3f51b5',
  primaryDarkColor: '#303f9f',
  accentColor: '#ff4081',
  sansFont: 'Roboto, system-ui, -apple-system, Segoe UI, sans-serif',
  tagline: 'Secure sign-in for your apps',
}

/**
 * Branding-map key -> CSS custom property. The auth shell is styled entirely
 * from these `--wf-*` variables (see authShell.css), so applying a tenant's
 * tokens here re-themes every auth page without touching component code. This
 * is the same mapping the Angular `TenantBrandingService` used.
 */
export const CSS_VAR_KEYS: Record<keyof TenantBranding & string, string> = {
  primaryColor: '--wf-blue',
  primaryDarkColor: '--wf-blue-dim',
  accentColor: '--wf-amber',
  accentDarkColor: '--wf-amber-dim',
  bgColor: '--wf-bg',
  bg2Color: '--wf-bg-2',
  bg3Color: '--wf-bg-3',
  borderColor: '--wf-border',
  textColor: '--wf-text',
  text2Color: '--wf-text-2',
  text3Color: '--wf-text-3',
  displayFont: '--wf-display',
  sansFont: '--wf-sans',
  monoFont: '--wf-mono',
} as Record<keyof TenantBranding & string, string>
