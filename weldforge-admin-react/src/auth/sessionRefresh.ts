import { accessTokenStore } from './accessTokenStore'

// Base for API calls (see api/client.ts). Empty in the built image.
const BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? ''

export interface RefreshResponse {
  token: string
  expiresIn: number
}

/**
 * POST /api/auth/refresh for THIS session's tenant (B-TEN-7).
 *
 * The backend keeps one refresh cookie per tenant and answers a refresh only
 * for the tenant the request names. On the apex — where this portal runs —
 * nothing in the host names the tenant, so name it explicitly with the
 * persisted session-tenant hint (a non-secret slug, not the token: WF-15 moved
 * the token into memory, so on a cold load there is none to read).
 *
 * Uses `fetch` directly, never `apiFetch`, so a 401 here can never recurse
 * into the reactive refresh path.
 */
export async function refreshSession(): Promise<RefreshResponse> {
  const tenant = accessTokenStore.tenant.get()
  const headers: Record<string, string> = {}
  if (tenant) headers['X-Tenant-Slug'] = tenant

  const res = await fetch(`${BASE}/api/auth/refresh`, {
    method: 'POST',
    credentials: 'include',
    headers,
  })
  if (!res.ok) throw new Error(`refresh failed: ${res.status}`)
  return (await res.json()) as RefreshResponse
}

/**
 * One in-flight refresh at a time, shared by every caller in this tab.
 *
 * The refresh token is single-use and rotates, and the server treats a second
 * concurrent redemption of the same cookie value as theft: it revokes the whole
 * family, killing the session the winning rotation just created (B-AUTH-6).
 * That behaviour is correct and must not be softened, so the rule lives here —
 * never redeem the cookie twice at once. The reactive 401 handler, the
 * proactive scheduler and the cold-load cookie adoption all go through this one
 * door.
 */
let inFlight: Promise<RefreshResponse> | null = null

export function sharedRefresh(): Promise<RefreshResponse> {
  if (inFlight) return inFlight
  const p = refreshSession().finally(() => {
    if (inFlight === p) inFlight = null
  })
  inFlight = p
  return p
}

/** Test seam: drop any shared refresh so one spec cannot leak into the next. */
export function resetSharedRefresh(): void {
  inFlight = null
}
