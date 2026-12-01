// Per-tenant branding tokens, mirrored from the backend `tenants.branding`
// JSON so the React portal themes exactly as the Angular one did. Every field
// is optional; unset falls back to the WeldForge defaults.
export interface TenantBranding {
  displayName?: string
  logoUrl?: string
  primaryColor?: string
  primaryDarkColor?: string
  accentColor?: string
  bgColor?: string
  bg2Color?: string
  textColor?: string
  displayFont?: string
  sansFont?: string
  tagline?: string
  eyebrow?: string
  headline?: string
  ctaLabel?: string
}

export const DEFAULT_BRANDING: TenantBranding = {
  displayName: 'WeldForge',
  primaryColor: '#3f51b5',
  primaryDarkColor: '#303f9f',
  accentColor: '#ff4081',
  sansFont: 'Roboto, system-ui, -apple-system, Segoe UI, sans-serif',
  tagline: 'Secure sign-in for your apps',
}
