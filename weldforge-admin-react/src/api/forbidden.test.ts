import { describe, it, expect, vi, afterEach } from 'vitest'
import { apiFetch, ForbiddenError, setOutgoingTenantResolver } from './client'
import { accessTokenStore } from '../auth/accessTokenStore'

function response(status: number, body: unknown): Response {
  return {
    status,
    ok: status >= 200 && status < 300,
    headers: new Headers(),
    clone() {
      return response(status, body)
    },
    json: async () => body,
    text: async () => JSON.stringify(body),
  } as unknown as Response
}

afterEach(() => {
  vi.unstubAllGlobals()
  setOutgoingTenantResolver(() => null)
  accessTokenStore.clear()
})

describe('apiFetch — 403 vs 401', () => {
  it('throws ForbiddenError (with the problem body) on a 403, never re-login', async () => {
    accessTokenStore.set('header.eyJzdWIiOiJ1In0.sig')
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => response(403, { detail: 'not your tenant' })),
    )
    await expect(apiFetch('/api/admin/tenants')).rejects.toBeInstanceOf(ForbiddenError)
    try {
      await apiFetch('/api/admin/tenants')
    } catch (e) {
      expect((e as ForbiddenError).problem).toEqual({ detail: 'not your tenant' })
    }
  })

  it('returns a 200 response unchanged', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => response(200, { ok: true })),
    )
    const res = await apiFetch('/api/admin/tenants')
    expect(res.status).toBe(200)
  })
})

describe('outgoing tenant resolver', () => {
  it('stamps X-WF-Tenant from the registered resolver when the call names none', async () => {
    let seen: Headers | null = null
    accessTokenStore.set('header.eyJzdWIiOiJ1In0.sig')
    setOutgoingTenantResolver(() => 'acme')
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_url: string, init: RequestInit) => {
        seen = new Headers(init.headers)
        return response(200, {})
      }),
    )
    await apiFetch('/api/admin/users')
    expect(seen!.get('X-WF-Tenant')).toBe('acme')
  })

  it('lets an explicit opts.tenant win over the resolver', async () => {
    let seen: Headers | null = null
    accessTokenStore.set('header.eyJzdWIiOiJ1In0.sig')
    setOutgoingTenantResolver(() => 'acme')
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_url: string, init: RequestInit) => {
        seen = new Headers(init.headers)
        return response(200, {})
      }),
    )
    await apiFetch('/api/admin/users', { tenant: 'globex' })
    expect(seen!.get('X-WF-Tenant')).toBe('globex')
  })
})
