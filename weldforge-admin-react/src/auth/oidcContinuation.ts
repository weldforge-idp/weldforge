// React port of the Angular `core/oidc-continuation.ts`. The `oidcReturnTo`
// continuation is carried through every auth screen so that a user who began
// at a relying party is sent back there after signing in. The value is
// attacker-supplied (a query parameter), so every redirect built from it is
// validated against our own base domain — an open redirect on an identity
// provider is worth more to an attacker than on an ordinary site.

/** The base domain we will redirect back to. Set at build time; else derive
 *  the last two labels of the current host as a dev-only fallback. */
export function defaultBaseDomain(): string {
  const configured = (import.meta.env.VITE_PUBLIC_BASE_DOMAIN as string | undefined)?.trim()
  if (configured) return configured.toLowerCase()
  try {
    const parts = window.location.hostname.toLowerCase().split('.')
    return parts.length >= 2 ? parts.slice(-2).join('.') : window.location.hostname.toLowerCase()
  } catch {
    return ''
  }
}

/** Read the raw (still base64url-encoded) continuation, if present. */
export function readOidcReturnTo(params: URLSearchParams | Record<string, unknown>): string | null {
  const v = params instanceof URLSearchParams ? params.get('oidcReturnTo') : params['oidcReturnTo']
  return typeof v === 'string' && v.length > 0 ? v : null
}

/** Query params to forward to a sibling auth screen so the continuation survives. */
export function forwardOidcParams(
  params: URLSearchParams | Record<string, unknown>,
): Record<string, string> {
  const v = readOidcReturnTo(params)
  return v ? { oidcReturnTo: v } : {}
}

/**
 * Decode the continuation and return it ONLY if it is safe to redirect to:
 * https, and a host that is the base domain itself or a subdomain of it.
 * Guards against the classic suffix-match bug ("evil-weldforge.org",
 * "sso.weldforge.org.evil.com"). Returns null for anything else.
 */
export function safeOidcReturnUrl(raw: string | null, baseDomain?: string): string | null {
  if (!raw) return null

  let decoded: string
  try {
    // base64url -> base64. atob throws on malformed input.
    decoded = atob(raw.replace(/-/g, '+').replace(/_/g, '/'))
  } catch {
    return null
  }

  let url: URL
  try {
    url = new URL(decoded)
  } catch {
    return null
  }

  if (url.protocol !== 'https:') return null

  const host = url.hostname.toLowerCase()
  const base = (baseDomain ?? defaultBaseDomain()).trim().toLowerCase()
  if (!base) return null

  const ok = host === base || host.endsWith('.' + base)
  return ok ? url.toString() : null
}

export type PostAuthTarget =
  | { kind: 'external'; url: string }
  | { kind: 'internal'; route: string }

/**
 * Decide where to send a freshly-authenticated browser. Both inputs are
 * attacker-supplied query parameters, so both are validated: `oidcReturnTo`
 * through {@link safeOidcReturnUrl}, and `returnUrl` must be a single-slash
 * absolute in-app path (never a protocol-relative `//evil.example`).
 */
export function resolvePostAuthTarget(
  params: URLSearchParams | Record<string, unknown>,
  fallbackRoute = '/tenants',
  baseDomain?: string,
): PostAuthTarget {
  const external = safeOidcReturnUrl(readOidcReturnTo(params), baseDomain)
  if (external) return { kind: 'external', url: external }

  const raw = params instanceof URLSearchParams ? params.get('returnUrl') : params['returnUrl']
  const candidate = typeof raw === 'string' ? raw.trim() : ''
  const safeRoute =
    candidate.startsWith('/') && !candidate.startsWith('//') ? candidate : fallbackRoute
  return { kind: 'internal', route: safeRoute }
}

/**
 * The `client_id` of the OIDC request a login was bounced out of, used to brand
 * the sign-in screen for the specific application. Built on
 * {@link safeOidcReturnUrl}, so a continuation naming a foreign origin yields no
 * client id — this is not the one place that trusts the parameter.
 */
export function oidcClientIdFrom(raw: string | null, baseDomain?: string): string | null {
  const safe = safeOidcReturnUrl(raw, baseDomain)
  if (!safe) return null
  try {
    const id = new URL(safe).searchParams.get('client_id')
    return id && id.trim() ? id.trim() : null
  } catch {
    return null
  }
}

// ---- Carrying the continuation across a social sign-in -------------------
// A social sign-in leaves this origin (to Google and back), so the value
// cannot ride the URL. sessionStorage survives the round trip, is tab-scoped,
// and stores the RAW value — validation still happens on read via
// safeOidcReturnUrl, so storage is never a way to smuggle in an unchecked URL.

const PENDING_KEY = 'wf_oidc_continuation'
const PENDING_TTL_MS = 10 * 60 * 1000

/** Remember the continuation across a sign-in that leaves this origin. A no-op
 *  with nothing to carry, which also clears any stale value. */
export function stashOidcContinuation(raw: string | null): void {
  try {
    if (!raw) {
      sessionStorage.removeItem(PENDING_KEY)
      return
    }
    sessionStorage.setItem(PENDING_KEY, JSON.stringify({ raw, at: Date.now() }))
  } catch {
    /* private mode / blocked storage — the sign-in still works, just ends here */
  }
}

/** Take back the continuation, if there is a usable one. Single-use and
 *  time-limited, so an abandoned sign-in cannot hijack a later visit. */
export function takeOidcContinuation(baseDomain?: string): string | null {
  let stored: string | null = null
  try {
    stored = sessionStorage.getItem(PENDING_KEY)
    sessionStorage.removeItem(PENDING_KEY)
  } catch {
    return null
  }
  if (!stored) return null

  let raw: unknown
  let at: unknown
  try {
    ;({ raw, at } = JSON.parse(stored))
  } catch {
    return null
  }
  if (typeof raw !== 'string' || typeof at !== 'number') return null
  if (!Number.isFinite(at) || Date.now() - at > PENDING_TTL_MS || at > Date.now()) return null

  return safeOidcReturnUrl(raw, baseDomain)
}
