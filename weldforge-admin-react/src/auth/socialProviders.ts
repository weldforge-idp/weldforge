import { externalNavigate } from './externalNavigator'
import { forwardOidcParams, stashOidcContinuation } from './oidcContinuation'

const BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? ''

export interface SocialProvider {
  provider: string
  displayName?: string
}

/**
 * The tenant's enabled social providers, from a public endpoint. A dead
 * "Sign in with Google" button is worse than none, so the login page only
 * renders a provider the server returns. Returns [] on any error.
 */
export async function fetchSocialProviders(slug: string): Promise<SocialProvider[]> {
  try {
    const res = await fetch(
      `${BASE}/api/auth/tenants/${encodeURIComponent(slug)}/social-providers`,
      { headers: { Accept: 'application/json' } },
    )
    if (!res.ok) return []
    const list = (await res.json()) as SocialProvider[] | null
    return Array.isArray(list) ? list : []
  } catch {
    return []
  }
}

/**
 * Hand the browser to Spring Security's social entry point. A full navigation,
 * not an XHR: the provider answers with a redirect to its own sign-in page and
 * the whole point is to leave this origin.
 *
 * The OIDC continuation is carried through so a social sign-in works as the
 * first step of an /authorize flow. The query parameter does NOT survive the
 * provider (Spring drops it building the authorization request), so it is also
 * stashed in sessionStorage, which is what actually gets it back on the
 * callback. Verified against production 2026-10-12.
 */
export function signInWith(
  slug: string,
  provider: string,
  params: Record<string, string>,
): void {
  const forwarded = forwardOidcParams(params)
  stashOidcContinuation(forwarded.oidcReturnTo ?? null)
  const query = forwarded.oidcReturnTo
    ? `?oidcReturnTo=${encodeURIComponent(forwarded.oidcReturnTo)}`
    : ''
  externalNavigate(
    `${BASE}/oauth2/authorization/${slug}-${provider.toLowerCase()}${query}`,
  )
}

export function titleCase(v: string): string {
  return v ? v.charAt(0).toUpperCase() + v.slice(1).toLowerCase() : v
}
