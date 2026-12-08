import { useEffect, useState } from 'react'
import { CSS_VAR_KEYS, type TenantBranding, type TenantPublicConfig } from '../theme/branding'
import { slugFromHost } from './publicHost'
import { oidcClientIdFrom } from './oidcContinuation'

const BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? ''

/**
 * Fetch the public branding document for a tenant. `clientId` (optional) only
 * narrows the branding to the application being signed in to; an unknown one
 * yields the tenant's branding, so a stale value degrades to the tenant
 * default rather than failing the page. Returns null on any error — a branding
 * failure must never block sign-in, so callers render the unbranded shell.
 */
export async function fetchTenantBranding(
  slug: string,
  clientId?: string | null,
): Promise<TenantPublicConfig | null> {
  const trimmed = (slug ?? '').trim()
  if (!trimmed) return null
  const q = clientId ? `?client_id=${encodeURIComponent(clientId)}` : ''
  try {
    const res = await fetch(
      `${BASE}/api/auth/tenants/${encodeURIComponent(trimmed)}/branding${q}`,
      { headers: { Accept: 'application/json' } },
    )
    if (!res.ok) return null
    return (await res.json()) as TenantPublicConfig
  } catch {
    return null
  }
}

/** Apply a tenant's branding tokens to the document as `--wf-*` CSS variables. */
export function applyBrandingToDocument(config: TenantPublicConfig | null): void {
  if (typeof document === 'undefined') return
  const root = document.documentElement
  // Clear any previous tenant's overrides first.
  for (const cssVar of Object.values(CSS_VAR_KEYS)) root.style.removeProperty(cssVar)
  document.body.classList.remove('wf-light')

  const payload: TenantBranding = config?.branding ?? {}
  for (const [key, cssVar] of Object.entries(CSS_VAR_KEYS)) {
    const v = payload[key as keyof TenantBranding]
    if (typeof v === 'string' && v.length > 0) root.style.setProperty(cssVar, v)
  }
  // A light tenant needs the body class too; the `--wf-*` vars alone leave
  // a light page with dark, unreadable form fields (parity with Angular).
  if (payload.theme === 'light') document.body.classList.add('wf-light')
}

export interface TenantBrandingState {
  config: TenantPublicConfig | null
  /** True once the fetch has resolved (success or failure). */
  loaded: boolean
  /** Convenience: the inner token map, or an empty object. */
  tokens: TenantBranding
}

/**
 * Resolve the current page's tenant branding and apply it to the document.
 *
 * Resolves the slug from the host ({slug}.{baseDomain}); on the apex or in
 * local dev the slug is null and the hook stays in the unbranded default
 * (loaded=true, config=null) so pages render immediately. The OIDC
 * continuation's `client_id` narrows the branding to the calling application.
 */
export function useTenantBranding(oidcReturnTo?: string | null): TenantBrandingState {
  const [config, setConfig] = useState<TenantPublicConfig | null>(null)
  const [loaded, setLoaded] = useState(false)

  useEffect(() => {
    let cancelled = false
    const slug = slugFromHost()
    if (!slug) {
      applyBrandingToDocument(null)
      setLoaded(true)
      return
    }
    const clientId = oidcClientIdFrom(oidcReturnTo ?? null)
    void fetchTenantBranding(slug, clientId).then((c) => {
      if (cancelled) return
      applyBrandingToDocument(c)
      setConfig(c)
      setLoaded(true)
    })
    return () => {
      cancelled = true
    }
  }, [oidcReturnTo])

  return { config, loaded, tokens: config?.branding ?? {} }
}

/**
 * Whether a feature toggle is on. Unbranded (no config yet) defaults to ON —
 * the apex/portal and the pre-load state should offer registration and
 * recovery; a tenant that disables them carries an explicit `false`.
 */
export function toggleEnabled(
  config: TenantPublicConfig | null,
  key: 'registrationEnabled' | 'passwordRecoveryEnabled',
): boolean {
  return config ? !!config[key] : true
}
