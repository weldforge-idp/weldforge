import { accessTokenStore } from '../auth/accessTokenStore'

// Base for API calls. Empty in the built image (same-origin, the ingress
// forwards /api to the backend); the dev server proxies /api (vite.config.ts).
const BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? ''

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

/** Thrown on a 401 so callers can route to re-login (401 != 403). */
export class UnauthenticatedError extends Error {
  constructor() {
    super('unauthenticated')
    this.name = 'UnauthenticatedError'
  }
}

export interface ApiOptions extends RequestInit {
  /** Act in this tenant (its slug) — sent as X-WF-Tenant. Defaults to the
   *  session tenant. Row-scoped screens MUST pass the row's slug every call. */
  tenant?: string
}

export async function apiFetch(path: string, opts: ApiOptions = {}): Promise<Response> {
  const headers = new Headers(opts.headers)
  const token = accessTokenStore.get()
  if (token) headers.set('Authorization', `Bearer ${token}`)

  const tenant = opts.tenant ?? accessTokenStore.tenant.get() ?? undefined
  if (tenant) headers.set('X-WF-Tenant', tenant)
  if (opts.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  const res = await fetch(`${BASE}${path}`, {
    ...opts,
    headers,
    credentials: 'include',
  })

  if (res.status === 401) throw new UnauthenticatedError()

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
