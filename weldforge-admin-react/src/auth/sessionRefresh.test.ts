import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { sharedRefresh, resetSharedRefresh } from './sessionRefresh'
import { accessTokenStore } from './accessTokenStore'

interface Deferred<T> {
  promise: Promise<T>
  resolve: (v: T) => void
  reject: (e: unknown) => void
}
function defer<T>(): Deferred<T> {
  let resolve!: (v: T) => void
  let reject!: (e: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

function okResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })
}

describe('sharedRefresh', () => {
  beforeEach(() => {
    resetSharedRefresh()
    accessTokenStore.tenant.clear()
  })
  afterEach(() => {
    resetSharedRefresh()
    accessTokenStore.tenant.clear()
    vi.restoreAllMocks()
  })

  it('collapses concurrent callers onto a single /refresh request', async () => {
    const d = defer<Response>()
    const fetchMock = vi.fn().mockReturnValue(d.promise)
    vi.stubGlobal('fetch', fetchMock)

    const a = sharedRefresh()
    const b = sharedRefresh()
    expect(fetchMock).toHaveBeenCalledTimes(1) // one in-flight refresh, not two

    d.resolve(okResponse({ token: 'tok-1', expiresIn: 300 }))
    const [ra, rb] = await Promise.all([a, b])
    expect(ra).toEqual({ token: 'tok-1', expiresIn: 300 })
    expect(rb).toEqual(ra)
  })

  it('names the session tenant via X-Tenant-Slug', async () => {
    accessTokenStore.tenant.set('acme')
    const fetchMock = vi.fn().mockResolvedValue(okResponse({ token: 't', expiresIn: 1 }))
    vi.stubGlobal('fetch', fetchMock)

    await sharedRefresh()
    const [url, init] = fetchMock.mock.calls[0]
    expect(String(url)).toContain('/api/auth/refresh')
    expect((init as RequestInit).credentials).toBe('include')
    expect((init as { headers: Record<string, string> }).headers['X-Tenant-Slug']).toBe('acme')
  })

  it('starts a fresh request once the previous one settled (sequential)', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(okResponse({ token: 't1', expiresIn: 1 }))
      .mockResolvedValueOnce(okResponse({ token: 't2', expiresIn: 1 }))
    vi.stubGlobal('fetch', fetchMock)

    expect((await sharedRefresh()).token).toBe('t1')
    expect((await sharedRefresh()).token).toBe('t2')
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('propagates a failure to all waiters and resets so the next call retries', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(null, { status: 401 }))
      .mockResolvedValueOnce(okResponse({ token: 'recovered', expiresIn: 1 }))
    vi.stubGlobal('fetch', fetchMock)

    await expect(sharedRefresh()).rejects.toThrow()
    // in-flight was cleared on rejection, so a subsequent call makes a new request
    expect((await sharedRefresh()).token).toBe('recovered')
  })
})
