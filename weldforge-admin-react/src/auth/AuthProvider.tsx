import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react'
import { accessTokenStore } from './accessTokenStore'
import { setSessionExpiredHandler } from '../api/client'
import {
  adoptCookieSession,
  decodeToken,
  login as apiLogin,
  logout as apiLogout,
  register as apiRegister,
  verifyMfa as apiVerifyMfa,
  type AuthResponse,
  type LoginCredentials,
  type MfaFactorType,
  type SessionUser,
} from './authApi'

export interface AuthContextValue {
  /** True once the cold-load cookie-adoption attempt has completed. Routes
   *  should wait for this before deciding signed-in vs signed-out. */
  bootstrapped: boolean
  isAuthenticated: boolean
  user: SessionUser | null
  token: string | null
  login: (credentials: LoginCredentials, tenant?: string | null) => Promise<AuthResponse>
  verifyMfa: (
    body: {
      challengeToken: string
      type: MfaFactorType
      code?: string
      backupCode?: string
      webauthnResponse?: string
    },
    tenant?: string | null,
  ) => Promise<AuthResponse>
  register: (
    body: { name: string; email: string; password: string },
    tenant?: string | null,
  ) => Promise<AuthResponse>
  logout: () => Promise<void>
  /** Re-attempt cookie adoption (used after a social-sign-in landing). */
  adopt: () => Promise<boolean>
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }): React.JSX.Element {
  const [token, setToken] = useState<string | null>(() => accessTokenStore.get())
  const [bootstrapped, setBootstrapped] = useState(false)
  const booted = useRef(false)

  useEffect(() => {
    // Keep React state in lockstep with the in-memory store, which also
    // receives cross-tab token changes over its BroadcastChannel.
    const unsub = accessTokenStore.subscribe((t) => setToken(t))

    // A genuine session expiry (reactive refresh failed) clears the store,
    // which the subscription above already reflects; the handler is the hook
    // for anything extra the app wants on expiry (kept minimal here).
    setSessionExpiredHandler(() => setToken(null))

    // Cold load: the access token lives in memory only, so a reload starts
    // signed-out until a cookie session is adopted. Run once (StrictMode-safe:
    // sharedRefresh collapses the double-invoke into one request).
    if (!booted.current) {
      booted.current = true
      void adoptCookieSession().finally(() => setBootstrapped(true))
    }

    return () => {
      unsub()
      setSessionExpiredHandler(() => {})
    }
  }, [])

  const value: AuthContextValue = {
    bootstrapped,
    isAuthenticated: !!token,
    user: decodeToken(token),
    token,
    login: apiLogin,
    verifyMfa: apiVerifyMfa,
    register: apiRegister,
    logout: apiLogout,
    adopt: adoptCookieSession,
  }

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used within <AuthProvider>')
  return ctx
}
