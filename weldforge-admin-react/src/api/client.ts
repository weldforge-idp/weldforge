import { accessTokenStore } from '../auth/accessTokenStore'
import { sharedRefresh } from '../auth/sessionRefresh'
import { scheduleFromToken, cancelScheduledRefresh } from '../auth/tokenRefreshScheduler'

// Base for API calls. Empty in the built image (same-origin, the ingress
// forwards /api to the backend); the dev server proxies /api (vite.config.ts).
const BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? ''

/**
 * Endpoints whose 401 means "bad credentials", not "session expired". A 401
 * here is a verdict on what the user just typed (login, MFA code, a password
 * re-check), so it must surface to the form, never trigger a refresh + replay +
 * redirect-to-login cascade. The last two re-verify the account password
 * inside the request and belong here for the same reason. A locked account is a
 * 423, not a 401, so it never reaches this path.
 */
const PRE_AUTH_PATHS = [
  '/api/auth/login',
  '/api/auth/refresh',
  '/api/auth/register',
  '/api/auth/mfa/verify',
  '/api/auth/forgot-password',
  '/api/auth/reset-password',
  '/api/auth/verify-email',
  '/api/auth/resend-verification',
  '/api/auth/mfa/reset',
  '/api/auth/change-password',
]

function isPreAuth(path: string): boolean {
  return PRE_AUTH_PATHS.some((p) => path.includes(p))
}

/**
 * Thrown when the server acts in a different tenant than the one the call
 * asked for. The one-selector / refuse-don't-fall-back rule: a mismatch is an
 * error, never silently accepted, so a lost selector cannot misdirect a write.
 */
export class ActingTenantMismatchError extends Error {
  constructor(
    readonly requested: string,
    readonly acting: string,
  ) {
    super(`server acted in tenant "${acting}" but the call targeted "${requested}"`)
    this.name = 'ActingTenantMismatchError'
  }
}

/** Thrown on a genuine 401 (after refresh failed) so callers route to re-login (401 != 403). */
export class UnauthenticatedError extends Error {
  constructor() {
    super('unauthenticated')
    this.name = 'UnauthenticatedError'
  }
}

/**
 * Thrown on a 403 — the session is valid but lacks permission for this action
 * (wrong role, or a tenant the caller cannot administer). This is NOT a reason
 * to re-login: surfacing it as a permissions error, distinct from
 * UnauthenticatedError, is what keeps a signed-in-but-unauthorised user off the
 * sign-in page. The `problem` is the parsed RFC 9457 body when present.
 */
export class ForbiddenError extends Error {
  constructor(readonly problem?: unknown) {
    super('forbidden')
    this.name = 'ForbiddenError'
  }
}

// Resolver for the tenant an admin call acts in when the caller does not name
// one (opts.tenant). A super-admin's picker registers this; the default
// (no selection) yields null, so the call acts in the JWT's home tenant. This
// is the single selector path — the server still refuses, never falls back,
// for a tenant the caller cannot administer (CrossTenantSelectorFilter).
let outgoingTenantResolver: () => string | null = () => null
export function setOutgoingTenantResolver(fn: () => string | null): void {
  outgoingTenantResolver = fn
}

// The app registers a handler (AuthProvider) that reacts to a genuine session
// expiry — clear UI auth state and route to /login?reason=session_expired.
// Kept as a settable hook so the client stays framework-agnostic and testable.
let sessionExpiredHandler: () => void = () => {}
export function setSessionExpiredHandler(fn: () => void): void {
  sessionExpiredHandler = fn
}

export interface ApiOptions extends RequestInit {
  /** Act in this tenant (its slug) — sent as X-WF-Tenant. Defaults to the
   *  session tenant. Row-scoped screens MUST pass the row's slug every call. */
  tenant?: string
}

function endGenuineAuthFailure(): UnauthenticatedError {
  accessTokenStore.clear()
  cancelScheduledRefresh()
  sessionExpiredHandler()
  return new UnauthenticatedError()
}

/**
 * Authenticated API fetch with reactive refresh.
 *
 * On a 401 from an authed path: fire ONE shared refresh (collapsed across all
 * callers, so a single-use cookie is never redeemed twice at once), then replay
 * the request once. If the replay also 401s, or the refresh itself fails, the
 * session is genuinely gone — clear state and surface UnauthenticatedError. A
 * 401 from a PRE_AUTH path is returned as-is for the caller to render.
 */
export async function apiFetch(
  path: string,
  opts: ApiOptions = {},
  _retried = false,
): Promise<Response> {
  const headers = new Headers(opts.headers)
  const token = accessTokenStore.get()
  if (token) headers.set('Authorization', `Bearer ${token}`)

  const tenant =
    opts.tenant ?? outgoingTenantResolver() ?? accessTokenStore.tenant.get() ?? undefined
  if (tenant) headers.set('X-WF-Tenant', tenant)
  if (opts.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  const res = await fetch(`${BASE}${path}`, { ...opts, headers, credentials: 'include' })

  if (res.status === 401) {
    // Pre-auth 401 is a credential verdict — hand it back for the form to render.
    if (isPreAuth(path)) return res
    // A retried request that 401s again is a genuine auth failure.
    if (_retried) throw endGenuineAuthFailure()
    // First 401 on an authed path: assume the short-lived access JWT lapsed.
    try {
      const refreshed = await sharedRefresh()
      accessTokenStore.set(refreshed.token)
      scheduleFromToken(refreshed.token)
    } catch {
      throw endGenuineAuthFailure()
    }
    return apiFetch(path, opts, true)
  }

  if (res.status === 403) {
    // Authenticated but not permitted. A 403 is never a refresh/re-login
    // trigger — it is a permissions verdict the UI shows as such.
    let problem: unknown = null
    try {
      problem = await res.clone().json()
    } catch {
      /* no body / not JSON */
    }
    throw new ForbiddenError(problem)
  }

  const acting = res.headers.get('X-WF-Acting-Tenant')
  if (tenant && acting && acting !== tenant) {
    throw new ActingTenantMismatchError(tenant, acting)
  }
  return res
}

/** Convenience JSON helper that throws on a non-2xx (after the guards above). */
export async function apiJson<T>(path: string, opts: ApiOptions = {}): Promise<T> {
  const res = await apiFetch(path, opts)
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`)
  return (await res.json()) as T
}
