import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { apiFetch, ActingTenantMismatchError, UnauthenticatedError } from './client'
import { accessTokenStore } from '../auth/accessTokenStore'

function response(status: number, headers: Record<string, string> = {}): Response {
  return new Response(null, { status, headers })
}

describe('apiFetch', () => {
  beforeEach(() => {
    accessTokenStore.set('jwt-123')
  })
  afterEach(() => {
    accessTokenStore.clear()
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
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(response(200, { 'X-WF-Acting-Tenant': 'other' })),
    )
    await expect(apiFetch('/api/admin/users', { tenant: 'acme' })).rejects.toBeInstanceOf(
      ActingTenantMismatchError,
    )
  })

  it('throws UnauthenticatedError on 401', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response(401)))
    await expect(apiFetch('/api/admin/users', { tenant: 'acme' })).rejects.toBeInstanceOf(
      UnauthenticatedError,
    )
  })
})
