import { accessTokenStore } from './accessTokenStore'
import { sharedRefresh } from './sessionRefresh'

// Proactively rotates the access JWT just before it expires (the token has a
// short server TTL — 5 min on the default tenant). Without this, every call
// after expiry would 401 once and pay an extra round-trip through the reactive
// refresh in api/client.ts. React port of the Angular TokenRefreshScheduler.
//
// Multi-tab: refresh tokens rotate with reuse detection, so two tabs redeeming
// the same cookie at once is read as theft and logs the user out everywhere.
// Only one tab (the "leader", a best-effort localStorage claim) performs the
// proactive refresh; it broadcasts the new token and the others adopt it via
// the accessTokenStore BroadcastChannel. Brief overlaps are still possible, and
// the reactive 401 handler remains the safety net.

const LEEWAY_SECONDS = 30
const MIN_DELAY_MS = 1_000
const TAB_ID = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
const LEADER_KEY = 'wf_refresh_leader'
const LEADER_TTL_MS = 10_000

let timer: ReturnType<typeof setTimeout> | null = null

/** Decode a JWT's `exp` (seconds since epoch), or null if missing/unparseable. */
export function parseExp(token: string | null | undefined): number | null {
  if (!token) return null
  const parts = token.split('.')
  if (parts.length !== 3) return null
  try {
    const payload = JSON.parse(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/'))) as {
      exp?: unknown
    }
    return typeof payload.exp === 'number' ? payload.exp : null
  } catch {
    return null
  }
}

/** Cancel the pending timer (used by logout). Safe to call repeatedly. */
export function cancelScheduledRefresh(): void {
  if (timer != null) {
    clearTimeout(timer)
    timer = null
  }
}

/**
 * Schedule a proactive refresh for `exp - LEEWAY`. Call on app boot (after the
 * cold-load cookie adoption), after a fresh login/MFA-verify, and after the
 * reactive 401 handler rotates the token. Cancels any existing timer first;
 * if the token is already past the leeway point, refreshes almost immediately.
 */
export function scheduleFromToken(token: string | null | undefined): void {
  cancelScheduledRefresh()
  if (!token) return
  const exp = parseExp(token)
  if (exp == null) return

  const delayMs = Math.max(MIN_DELAY_MS, exp * 1000 - Date.now() - LEEWAY_SECONDS * 1000)
  timer = setTimeout(() => {
    timer = null
    void refreshIfLeader()
  }, delayMs)
}

async function refreshIfLeader(): Promise<void> {
  if (!claimLeader()) {
    // Another tab is the leader; it broadcasts the new token via the store's
    // BroadcastChannel. If nothing arrives, the next call's 401 handler copes.
    return
  }
  try {
    const res = await sharedRefresh()
    accessTokenStore.set(res.token) // store broadcasts to follower tabs
    scheduleFromToken(res.token)
  } catch {
    // Next /api call will 401 and the reactive handler decides (redirect to
    // login if the family was revoked or the cookie truly lapsed).
  } finally {
    releaseLeader()
  }
}

// ---- Leader election (localStorage-based, best-effort) -------------------
function claimLeader(): boolean {
  try {
    const now = Date.now()
    const raw = localStorage.getItem(LEADER_KEY)
    if (raw) {
      try {
        const { tab, until } = JSON.parse(raw) as { tab: string; until: number }
        if (tab !== TAB_ID && until > now) return false
      } catch {
        /* corrupt claim — treat as no claim */
      }
    }
    localStorage.setItem(LEADER_KEY, JSON.stringify({ tab: TAB_ID, until: now + LEADER_TTL_MS }))
    return true
  } catch {
    // No storage (private mode): behave as the leader so the refresh still runs
    // in a single-tab context.
    return true
  }
}

function releaseLeader(): void {
  try {
    const raw = localStorage.getItem(LEADER_KEY)
    if (!raw) return
    const { tab } = JSON.parse(raw) as { tab: string }
    if (tab === TAB_ID) localStorage.removeItem(LEADER_KEY)
  } catch {
    /* ignore */
  }
}
