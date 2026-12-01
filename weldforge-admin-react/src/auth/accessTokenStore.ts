// The access JWT is held in memory ONLY (B-WF-15): never in localStorage,
// where an XSS could read it. Only the non-secret tenant slug is persisted,
// so a cold load knows which tenant's refresh cookie to renew. Cross-tab
// coordination is via BroadcastChannel, not a storage event.
//
// This is the React port of the Angular AccessTokenStore and keeps the same
// contract so the rest of the app (fetch client, refresh scheduler) is a
// straight translation.

const TENANT_KEY = 'wf_session_tenant'
const LEGACY_TOKEN_KEYS = ['access_token', 'wf_access_token']

type Listener = (token: string | null) => void

let accessToken: string | null = null
const listeners = new Set<Listener>()

const channel: BroadcastChannel | null =
  typeof BroadcastChannel !== 'undefined' ? new BroadcastChannel('wf_auth') : null

function emit(token: string | null): void {
  for (const l of listeners) l(token)
}

// Purge any legacy token a previous build may have left in storage.
try {
  for (const k of LEGACY_TOKEN_KEYS) localStorage.removeItem(k)
} catch {
  /* storage unavailable (private mode, blocked) — ignore */
}

if (channel) {
  channel.addEventListener('message', (e: MessageEvent) => {
    const data = e.data as { type?: string; token?: string | null } | null
    if (!data) return
    if (data.type === 'token') {
      accessToken = data.token ?? null
      emit(accessToken)
    } else if (data.type === 'clear') {
      accessToken = null
      emit(null)
    }
  })
}

export const accessTokenStore = {
  get(): string | null {
    return accessToken
  },
  set(token: string | null): void {
    accessToken = token
    emit(token)
    channel?.postMessage({ type: 'token', token })
  },
  clear(): void {
    accessToken = null
    emit(null)
    channel?.postMessage({ type: 'clear' })
  },
  subscribe(l: Listener): () => void {
    listeners.add(l)
    return () => listeners.delete(l)
  },
  tenant: {
    get(): string | null {
      try {
        return localStorage.getItem(TENANT_KEY)
      } catch {
        return null
      }
    },
    set(slug: string): void {
      try {
        localStorage.setItem(TENANT_KEY, slug)
      } catch {
        /* ignore */
      }
    },
    clear(): void {
      try {
        localStorage.removeItem(TENANT_KEY)
      } catch {
        /* ignore */
      }
    },
  },
}
