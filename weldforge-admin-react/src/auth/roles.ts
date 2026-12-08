import type { SessionUser } from './authApi'

/**
 * Whether the session is a platform super-admin. Mirrors the backend rule
 * (CLAUDE.md "Admin calls"): super-admin is `sa` true OR `adm` === SUPER_ADMIN.
 * Both are read because the two are kept equal through
 * GlobalSuperAdminMembership; reading only one would miss a legitimate holder.
 */
export function isSuperAdmin(user: SessionUser | null): boolean {
  if (!user) return false
  if (user.sa === true) return true
  return user.adm === 'SUPER_ADMIN'
}

/** The JWT's home tenant slug, used as the acting tenant when none is picked. */
export function homeTenantSlug(user: SessionUser | null): string | null {
  const t = user?.tenant
  return typeof t === 'string' && t ? t : null
}
