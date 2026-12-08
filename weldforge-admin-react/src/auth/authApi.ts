import { accessTokenStore } from './accessTokenStore'
import { sharedRefresh } from './sessionRefresh'
import { scheduleFromToken, cancelScheduledRefresh } from './tokenRefreshScheduler'

const BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? ''

export type MfaFactorType = 'TOTP' | 'WEBAUTHN'

export interface AuthResponse {
  token?: string
  expiresIn?: number
  mfaRequired?: boolean
  mfaChallengeToken?: string
  availableFactors?: MfaFactorType[]
}

export interface LoginCredentials {
  identifier: string
  password: string
}

/** Decoded access-token claims the UI cares about. Loose by design. */
export interface SessionUser {
  sub?: string
  email?: string
  name?: string
  tenant?: string
  roles?: string[]
  [claim: string]: unknown
}

/**
 * POST a pre-auth endpoint. Uses `fetch` directly (not `apiFetch`): these
 * endpoints need no bearer, and a 401 from them is a credential verdict the
 * caller renders — it must not trigger the reactive refresh/redirect cascade.
 * Rejects with the parsed problem body on a non-2xx so forms can show it.
 */
async function postPublic<T>(path: string, body: unknown, tenant?: string | null): Promise<T> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  if (tenant) headers['X-Tenant-Slug'] = tenant
  const res = await fetch(`${BASE}${path}`, {
    method: 'POST',
    credentials: 'include',
    headers,
    body: body == null ? undefined : JSON.stringify(body),
  })
  const text = await res.text()
  const parsed = text ? (JSON.parse(text) as unknown) : null
  if (!res.ok) {
    const detail =
      (parsed && typeof parsed === 'object' && 'detail' in parsed
        ? String((parsed as { detail: unknown }).detail)
        : null) ?? `${res.status} ${res.statusText}`
    const err = new Error(detail) as Error & { status: number; body: unknown }
    err.status = res.status
    err.body = parsed
    throw err
  }
  return parsed as T
}

/** Persist a successful access token (unless MFA is still pending) and arm the
 *  proactive refresh. Records the tenant slug so cold-load refresh can name it. */
function storeIfAccess(res: AuthResponse, tenant?: string | null): void {
  if (res && res.token && !res.mfaRequired) {
    if (tenant) accessTokenStore.tenant.set(tenant)
    accessTokenStore.set(res.token)
    scheduleFromToken(res.token)
  }
}

export async function login(credentials: LoginCredentials, tenant?: string | null): Promise<AuthResponse> {
  const res = await postPublic<AuthResponse>('/api/auth/login', credentials, tenant)
  storeIfAccess(res, tenant)
  return res
}

export async function verifyMfa(
  body: {
    challengeToken: string
    type: MfaFactorType
    code?: string
    backupCode?: string
    webauthnResponse?: string
  },
  tenant?: string | null,
): Promise<AuthResponse> {
  const res = await postPublic<AuthResponse>('/api/auth/mfa/verify', body, tenant)
  storeIfAccess(res, tenant)
  return res
}

export async function register(
  body: { name: string; email: string; password: string },
  tenant?: string | null,
): Promise<AuthResponse> {
  const res = await postPublic<AuthResponse>('/api/auth/register', body, tenant)
  storeIfAccess(res, tenant)
  return res
}

export function forgotPassword(
  body: { email: string; returnTo?: string },
  tenant?: string | null,
): Promise<{ message: string }> {
  return postPublic('/api/auth/forgot-password', body, tenant)
}

export function resetPassword(
  body: { token: string; newPassword: string; email?: string },
  tenant?: string | null,
): Promise<{ message: string; returnTo?: string }> {
  return postPublic('/api/auth/reset-password', body, tenant)
}

export function verifyEmail(token: string, tenant?: string | null): Promise<{ message: string }> {
  return postPublic('/api/auth/verify-email', { token }, tenant)
}

export function resendVerification(email: string, tenant?: string | null): Promise<{ message: string }> {
  return postPublic('/api/auth/resend-verification', { email }, tenant)
}

/**
 * Pick up a session that exists only as cookies (e.g. after a social sign-in
 * 302, which has no JSON body for the SPA to read). One POST /api/auth/refresh
 * against the rotating cookie answers "is there a session?". Through
 * sharedRefresh, never refreshSession directly (single-use cookie). Returns
 * false rather than throwing when there is no session.
 */
export async function adoptCookieSession(): Promise<boolean> {
  try {
    const res = await sharedRefresh()
    if (res?.token) {
      accessTokenStore.set(res.token)
      scheduleFromToken(res.token)
      return true
    }
    return false
  } catch {
    return false
  }
}

/** Revoke the refresh-token family server-side, then drop all local state. */
export async function logout(): Promise<void> {
  try {
    await postPublic('/api/auth/logout-all', null, accessTokenStore.tenant.get())
  } catch {
    /* best-effort: never block logout on the network */
  }
  cancelScheduledRefresh()
  accessTokenStore.clear()
  accessTokenStore.tenant.clear()
}

export function isLoggedIn(): boolean {
  return !!accessTokenStore.get()
}

/** Decode the access JWT's claims, or null if missing/unparseable. */
export function decodeToken(token: string | null = accessTokenStore.get()): SessionUser | null {
  if (!token) return null
  const parts = token.split('.')
  if (parts.length !== 3) return null
  try {
    return JSON.parse(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/'))) as SessionUser
  } catch {
    return null
  }
}
