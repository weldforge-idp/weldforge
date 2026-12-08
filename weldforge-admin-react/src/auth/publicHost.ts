// Tenant slug resolution from the page host. This is the React port of the
// Angular `public-host.ts` helper and mirrors the backend
// `PublicHostProperties#slugFromHost` resolver in weldforge-auth, so browser,
// SPA and server agree on which tenant a request belongs to.
//
// End-user auth pages live at `https://{slug}.{baseDomain}/…`; the slug is the
// leftmost label of the host. See docs/auth-url-spec.md.

const SLUG_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$/
const RESERVED_LABELS = new Set(['www', 'api', 'admin', 'app', 'mail', 'static'])

/**
 * The configured public base domain (e.g. `sso.weldforge.org`). Comes from
 * `VITE_PUBLIC_BASE_DOMAIN` at build time; empty when unset, which disables
 * slug resolution (localhost dev defers to the tenant picker).
 */
export function publicBaseDomain(): string {
  return ((import.meta.env.VITE_PUBLIC_BASE_DOMAIN as string | undefined) ?? '').toLowerCase()
}

/**
 * Tenant slug derived from a host, or null for:
 *   - the apex base domain (admin portal);
 *   - reserved root labels (www, api, admin, app, mail, static);
 *   - any host not under the configured base domain;
 *   - single-label hosts (localhost, an IP, an ngrok id, etc.).
 */
export function slugFromHost(
  host: string = typeof window !== 'undefined' ? window.location.host : '',
  base: string = publicBaseDomain(),
): string | null {
  if (!host) return null
  if (!base || !base.includes('.')) return null

  let h = host.toLowerCase()
  const colon = h.indexOf(':')
  if (colon >= 0) h = h.substring(0, colon)
  if (!h || h === base) return null

  const suffix = '.' + base
  if (!h.endsWith(suffix)) return null
  const label = h.substring(0, h.length - suffix.length)
  if (!label || label.includes('.')) return null
  if (!SLUG_PATTERN.test(label)) return null
  if (RESERVED_LABELS.has(label)) return null
  return label
}
