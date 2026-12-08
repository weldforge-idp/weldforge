import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { setOutgoingTenantResolver } from '../api/client'
import { useAuth } from './AuthProvider'
import { homeTenantSlug, isSuperAdmin } from './roles'

const STORAGE_KEY = 'wf_acting_tenant'
const SLUG_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$/

function readInitial(): string | null {
  try {
    const raw = localStorage.getItem(STORAGE_KEY)
    return raw && SLUG_PATTERN.test(raw) ? raw : null
  } catch {
    return null
  }
}

export interface ActingTenantValue {
  /** Slug selected in the picker, or null to use the JWT's home tenant. */
  activeTenantSlug: string | null
  /** True only for a super-admin; gates the picker and the outgoing selector. */
  canPick: boolean
  setActingTenant: (slug: string | null) => void
  clear: () => void
}

const ActingTenantContext = createContext<ActingTenantValue | null>(null)

/**
 * React port of the Angular `TenantPickerService`. Holds the tenant a
 * super-admin is "acting as" and registers the outgoing-tenant resolver the
 * API client stamps as X-WF-Tenant on admin calls that do not name their own
 * tenant. Non-super-admins never set a selector, so the resolver yields null
 * and the server acts in the home tenant.
 *
 * The one-selector rule holds: this is the single place a default selector is
 * chosen; the server refuses (403), never silently falls back, for a tenant
 * the caller cannot administer.
 */
export function ActingTenantProvider({ children }: { children: ReactNode }) {
  const { user } = useAuth()
  const [active, setActive] = useState<string | null>(() => readInitial())
  const canPick = isSuperAdmin(user)

  const setActingTenant = useCallback((slug: string | null) => {
    if (slug === null) {
      setActive(null)
      try {
        localStorage.removeItem(STORAGE_KEY)
      } catch {
        /* ignore */
      }
      return
    }
    const normalized = slug.trim().toLowerCase()
    if (!SLUG_PATTERN.test(normalized)) return
    setActive(normalized)
    try {
      localStorage.setItem(STORAGE_KEY, normalized)
    } catch {
      /* ignore */
    }
  }, [])

  const clear = useCallback(() => setActingTenant(null), [setActingTenant])

  // Register the resolver the client reads. A plain function reading the
  // latest values each call — never memoised to a stale selection.
  const home = homeTenantSlug(user)
  useEffect(() => {
    setOutgoingTenantResolver(() => (canPick ? (active ?? home) : null))
    return () => setOutgoingTenantResolver(() => null)
  }, [canPick, active, home])

  const value = useMemo<ActingTenantValue>(
    () => ({ activeTenantSlug: active, canPick, setActingTenant, clear }),
    [active, canPick, setActingTenant, clear],
  )

  return <ActingTenantContext.Provider value={value}>{children}</ActingTenantContext.Provider>
}

export function useActingTenant(): ActingTenantValue {
  const ctx = useContext(ActingTenantContext)
  if (!ctx) throw new Error('useActingTenant must be used within <ActingTenantProvider>')
  return ctx
}
