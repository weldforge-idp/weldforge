import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import {
  apiFetch,
  ActingTenantMismatchError,
  UnauthenticatedError,
  setSessionExpiredHandler,
} from './client'
import { accessTokenStore } from '../auth/accessTokenStore'
import { resetSharedRefresh } from '../auth/sessionRefresh'

function response(status: number, headers: Record<string, string> = {}): Response {
  return new Response(null, { status, headers })
}
function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

/** Route fetch by URL substring; each route is a queue of response thunks
 *  (the last repeats). Lets us express "401 then 200" on the same path. */
function routeMock(routes: Record<string, Array<() => Response>>) {
  const counts: Record<string, number> = {}
  return vi.fn((url: RequestInfo | URL) => {
    const key = Object.keys(routes).find((k) => String(url).includes(k))
    if (!key) throw new Error(`no route for ${String(url)}`)
    const i = counts[key] ?? 0
    counts[key] = i + 1
    const arr = routes[key]
    return Promise.resolve(arr[Math.min(i, arr.length - 1)]())
  })
}

describe('apiFetch', () => {
  beforeEach(() => {
    resetSharedRefresh()
    accessTokenStore.set('jwt-123')
    setSessionExpiredHandler(() => {})
  })
  afterEach(() => {
    accessTokenStore.clear()
    resetSharedRefresh()
    setSessionExpiredHandler(() => {})
    vi.restoreAllMocks()
  })

  it('attaches the bearer token and the tenant selector', async () => {
    const fetchMock = vi.fn().mockResolvedValue(response(200))
    vi.stubGlobal('fetch', fetchMock)

    await apiFetch('/api/admin/tenants', { tenant: 'acme' })

    const [, init] = fetchMock.mock.calls[0]
    const headers = init.headers as Headers
    expect(headers.get('Authorization')).toBe('Bearer jwt-123')
    expect(headers.get('X-WF-Tenant')).toBe('acme')
  })

  it('throws ActingTenantMismatchError when the server acts elsewhere', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response(200, { 'X-WF-Acting-Tenant': 'other' })))
    await expect(apiFetch('/api/admin/users', { tenant: 'acme' })).rejects.toBeInstanceOf(
      ActingTenantMismatchError,
    )
  })

  it('refreshes once on 401 and replays the request successfully', async () => {
    vi.stubGlobal(
      'fetch',
      routeMock({
        '/api/admin/users': [() => response(401), () => response(200)],
        '/api/auth/refresh': [() => jsonResponse(200, { token: 'fresh-jwt', expiresIn: 300 })],
      }),
    )
    const res = await apiFetch('/api/admin/users', { tenant: 'acme' })
    expect(res.status).toBe(200)
    expect(accessTokenStore.get()).toBe('fresh-jwt') // rotated token stored
  })

  it('treats a second 401 after replay as a genuine auth failure', async () => {
    const onExpired = vi.fn()
    setSessionExpiredHandler(onExpired)
    vi.stubGlobal(
      'fetch',
      routeMock({
        '/api/admin/users': [() => response(401)], // always 401, even after refresh
        '/api/auth/refresh': [() => jsonResponse(200, { token: 'fresh-jwt', expiresIn: 300 })],
      }),
    )
    await expect(apiFetch('/api/admin/users', { tenant: 'acme' })).rejects.toBeInstanceOf(
      UnauthenticatedError,
    )
    expect(accessTokenStore.get()).toBeNull() // state cleared
    expect(onExpired).toHaveBeenCalledOnce()
  })

  it('surfaces UnauthenticatedError when the refresh itself fails', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response(401)))
    await expect(apiFetch('/api/admin/users', { tenant: 'acme' })).rejects.toBeInstanceOf(
      UnauthenticatedError,
    )
  })

  it('does NOT refresh on a 401 from a pre-auth path; returns the response', async () => {
    const fetchMock = vi.fn().mockResolvedValue(response(401))
    vi.stubGlobal('fetch', fetchMock)

    const res = await apiFetch('/api/auth/login', { method: 'POST', body: '{}' })
    expect(res.status).toBe(401)
    expect(fetchMock).toHaveBeenCalledTimes(1) // no refresh attempt
    expect(accessTokenStore.get()).toBe('jwt-123') // session untouched
  })
})
